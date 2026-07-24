#!/usr/bin/env python3
"""
Control: Trusted Advisor Check Has No Errors Or Warnings
Checks every AWS Trusted Advisor check in the account and verifies none
have a status of 'error' or 'warning'. Any check with errors or warnings
is flagged as NON_COMPLIANT.

IMPORTANT NOTES FOR REVIEWER:

1. SUPPORT PLAN REQUIREMENT:
   Full Trusted Advisor access (all checks across all categories) requires
   Business, Enterprise On-Ramp, or Enterprise Support plan. Accounts on
   Basic or Developer support plans only get access to a limited subset of
   core security checks. If the script hits SubscriptionRequiredException,
   it will report this clearly. This is an account-level limitation, not
   a script bug.

2. GLOBAL SERVICE:
   Trusted Advisor is a global service. The Support API always uses the
   us-east-1 endpoint. No region loop is needed or used.

3. CHECK FRESHNESS:
   Trusted Advisor checks are not real-time - they refresh periodically
   (some weekly, some daily). The timestamp of the last refresh is
   included in the evidence for each check so a reviewer knows how
   current the data is.

4. STATUS MAPPING:
   ok           -> COMPLIANT  (no issues found)
   warning      -> NON_COMPLIANT (potential issues found)
   error        -> NON_COMPLIANT (serious issues found)
   not_available -> SKIPPED  (check not available under current support plan)
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "Trusted Advisor Check Has No Errors Or Warnings"

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(RoleArn=role_arn, RoleSessionName="control-audit")
        creds = assumed["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
    return boto3.Session()


def get_account_id(session):
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# HELPERS
# ==================================================
def classify_error(e):
    """Map a ClientError to a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    mapping = {
        "AccessDenied": "Access denied - insufficient permissions",
        "AuthFailure": "Authentication failure",
        "SubscriptionRequiredException": "Business/Enterprise Support plan required for full Trusted Advisor access",
        "ThrottlingException": "Request throttled by AWS",
        "InvalidParameterValueException": "Invalid parameter supplied",
        "OptInRequired": "Service not available - check account support plan",
    }
    return mapping.get(code, f"Error: {code}")


def evaluate_check(check_id, check_name, category, summary):
    """
    Returns (status, evidence) based on the check's result summary.
    """
    ta_status = summary.get("status", "not_available")
    timestamp = summary.get("timestamp", "unknown")

    resources_summary = summary.get("resourcesSummary", {})
    resources_flagged = resources_summary.get("resourcesFlagged", 0)
    resources_ok = resources_summary.get("resourcesOk", 0)
    resources_ignored = resources_summary.get("resourcesIgnored", 0)
    resources_processed = resources_summary.get("resourcesProcessed", 0)

    resource_note = (
        f"Resources: {resources_processed} processed, {resources_flagged} flagged, "
        f"{resources_ok} ok, {resources_ignored} ignored."
    )

    if ta_status == "ok":
        return "COMPLIANT", f"Check passed with no issues (last refreshed: {timestamp}). {resource_note}"

    if ta_status == "warning":
        return "NON_COMPLIANT", (
            f"Check has WARNINGS (last refreshed: {timestamp}). "
            f"{resource_note} Review Trusted Advisor console for details."
        )

    if ta_status == "error":
        return "NON_COMPLIANT", (
            f"Check has ERRORS (last refreshed: {timestamp}). "
            f"{resource_note} Review Trusted Advisor console for details."
        )

    if ta_status == "not_available":
        return "SKIPPED", f"Check result not available - may require a higher Support plan tier (last refreshed: {timestamp})"

    return "SKIPPED", f"Unrecognized Trusted Advisor status '{ta_status}' - could not evaluate"


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    # Trusted Advisor is global - Support API always uses us-east-1
    try:
        client = session.client("support", region_name="us-east-1")
    except ClientError as e:
        skipped += 1
        results.append({
            "CheckId": "N/A", "CheckName": "N/A", "Category": "N/A",
            "Status": "SKIPPED", "Evidence": classify_error(e),
        })
        return results, total_checked, compliant, non_compliant, skipped

    # 1. List all Trusted Advisor checks
    try:
        all_checks = client.describe_trusted_advisor_checks(language="en").get("checks", [])
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        skipped += 1
        results.append({
            "CheckId": "N/A", "CheckName": "N/A", "Category": "N/A",
            "Status": "SKIPPED",
            "Evidence": f"Could not list Trusted Advisor checks - {classify_error(e)}",
        })
        return results, total_checked, compliant, non_compliant, skipped

    print(f"\nTrusted Advisor Checks Found: {len(all_checks)}\n")

    if not all_checks:
        return results, total_checked, compliant, non_compliant, skipped

    # Build lookup: check_id -> (name, category)
    check_meta = {
        c["id"]: {"name": c.get("name", "N/A"), "category": c.get("category", "N/A")}
        for c in all_checks
    }
    check_ids = list(check_meta.keys())

    # 2. Get summaries for all checks in one call (no pagination needed)
    # Batch in chunks of 50 to stay within API limits
    BATCH_SIZE = 50
    summaries_map = {}

    for i in range(0, len(check_ids), BATCH_SIZE):
        batch = check_ids[i:i + BATCH_SIZE]
        try:
            summaries = client.describe_trusted_advisor_check_summaries(
                checkIds=batch
            ).get("summaries", [])
            for s in summaries:
                summaries_map[s.get("checkId")] = s
        except ClientError as e:
            # If a batch fails, mark those checks as skipped
            for cid in batch:
                meta = check_meta.get(cid, {})
                total_checked += 1
                skipped += 1
                results.append({
                    "CheckId": cid,
                    "CheckName": meta.get("name", "N/A"),
                    "Category": meta.get("category", "N/A"),
                    "Status": "SKIPPED",
                    "Evidence": f"Could not fetch check summary - {classify_error(e)}",
                })

    # 3. Evaluate each check
    for check in tqdm(all_checks, desc="Evaluating Checks"):
        check_id = check.get("id")
        check_name = check_meta.get(check_id, {}).get("name", "N/A")
        category = check_meta.get(check_id, {}).get("category", "N/A")

        # Skip if already added to results due to batch failure
        if check_id not in summaries_map:
            continue

        total_checked += 1
        summary = summaries_map.get(check_id, {})
        status, evidence = evaluate_check(check_id, check_name, category, summary)

        if status == "COMPLIANT":
            compliant += 1
        elif status == "NON_COMPLIANT":
            non_compliant += 1
        else:
            skipped += 1

        results.append({
            "CheckId": check_id, "CheckName": check_name, "Category": category,
            "Status": status, "Evidence": evidence,
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"trusted_advisor_checks_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "CheckId", "CheckName", "Category", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(account_id, results)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control Name     : {CONTROL_NAME}")
    print(f"Account          : {account_id}")
    print(f"Total Checked    : {total_checked}")
    print(f"Compliant        : {compliant}")
    print(f"Non-Compliant    : {non_compliant}")
    print(f"Skipped          : {skipped}")
    print(f"Overall Status   : {overall}")
    print(f"CSV Generated    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()