#!/usr/bin/env python3
"""
Control: AWS Account Is Subscribed To An AWS Premium Support Plan
Checks whether the current AWS account is on a premium support plan
(Business, Enterprise On-Ramp, or Enterprise). Basic and Developer
support plans are non-compliant under this control.

HOW SUPPORT PLAN IS DETECTED:
There is no direct AWS API that returns "you are on Business support".
This script uses two complementary signals available through the Support
API to determine the plan tier:

SIGNAL 1 - Severity Level Presence:
  describe_severity_levels() returns the case severity levels available
  to the account. The "critical" and "urgent" severity levels are ONLY
  available on Business, Enterprise On-Ramp, and Enterprise plans.
  Basic and Developer plans have at most "low", "normal", "high".
  -> If "critical" appears in severity levels: Business or higher (COMPLIANT)
  -> If "critical" is absent: Basic or Developer (NON_COMPLIANT)

SIGNAL 2 - SubscriptionRequiredException:
  On some Basic plan accounts, the Support API itself is unavailable and
  any call throws SubscriptionRequiredException immediately.
  -> SubscriptionRequiredException = Basic plan, not premium (NON_COMPLIANT)

SEVERITY LEVEL MAPPING BY PLAN:
  Basic          : low, normal                          -> NON_COMPLIANT
  Developer      : low, normal, high                   -> NON_COMPLIANT
  Business       : low, normal, high, urgent, critical -> COMPLIANT
  Enterprise O-R : low, normal, high, urgent, critical -> COMPLIANT
  Enterprise     : low, normal, high, urgent, critical -> COMPLIANT

GLOBAL SERVICE: Support API always uses the us-east-1 endpoint.
This is an account-level check - one result per account, no region loop.
"""

import boto3
import argparse
import csv
from botocore.exceptions import ClientError

CONTROL_NAME = "AWS Account Is Subscribed To An AWS Premium Support Plan"

# Severity levels that indicate Business or higher support
PREMIUM_SEVERITY_LEVELS = {"critical", "urgent"}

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
        "SubscriptionRequiredException": "Support API inaccessible - account is on Basic support plan (no premium support)",
        "ThrottlingException": "Request throttled by AWS",
        "OptInRequired": "Support service not opted in",
    }
    return mapping.get(code, f"Error: {code}")


def evaluate_severity_levels(severity_levels):
    """
    Returns (status, detected_plan_tier, evidence) based on the
    set of severity level codes available to the account.
    """
    level_codes = {level.get("code", "").lower() for level in severity_levels}
    level_names = sorted([level.get("name", level.get("code", "")) for level in severity_levels])

    # Business/Enterprise On-Ramp/Enterprise have 'critical' and 'urgent'
    if PREMIUM_SEVERITY_LEVELS.issubset(level_codes):
        return "COMPLIANT", "Business/Enterprise", (
            f"Account has access to 'critical' and 'urgent' severity levels, "
            f"confirming Business or higher support plan. "
            f"Available severity levels: {', '.join(level_names)}"
        )

    # Developer plan has 'high' but not 'critical'/'urgent'
    if "high" in level_codes:
        return "NON_COMPLIANT", "Developer", (
            f"Account has 'high' severity but NOT 'critical'/'urgent' - "
            f"this indicates a Developer support plan, not a premium plan. "
            f"Available severity levels: {', '.join(level_names)}"
        )

    # Basic plan has only 'low' and 'normal'
    return "NON_COMPLIANT", "Basic", (
        f"Account only has basic severity levels - "
        f"this indicates a Basic support plan, not a premium plan. "
        f"Available severity levels: {', '.join(level_names)}"
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)

    results = []
    total_checked = 1  # Account-level check: always exactly one resource
    compliant = 0
    non_compliant = 0
    skipped = 0

    # Support API is global - always uses us-east-1 endpoint
    try:
        client = session.client("support", region_name="us-east-1")
    except Exception as e:
        skipped += 1
        results.append({
            "AccountId": account_id,
            "DetectedPlanTier": "UNKNOWN",
            "Status": "SKIPPED",
            "Evidence": f"Could not create Support API client - {str(e)}",
        })
        return results, total_checked, compliant, non_compliant, skipped

    # describe_severity_levels: available to all plans but returns different
    # levels depending on the support tier. SubscriptionRequiredException
    # on Basic accounts means the API is completely unavailable.
    try:
        severity_levels = client.describe_severity_levels(
            language="en"
        ).get("severityLevels", [])
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")

        if code == "SubscriptionRequiredException":
            # Basic plan - API entirely unavailable = definitively NOT premium
            non_compliant += 1
            results.append({
                "AccountId": account_id,
                "DetectedPlanTier": "Basic",
                "Status": "NON_COMPLIANT",
                "Evidence": (
                    "Support API returned SubscriptionRequiredException - "
                    "account is on Basic support plan. "
                    "Premium support (Business, Enterprise On-Ramp, or Enterprise) is required."
                ),
            })
        else:
            skipped += 1
            results.append({
                "AccountId": account_id,
                "DetectedPlanTier": "UNKNOWN",
                "Status": "SKIPPED",
                "Evidence": f"Could not call describe_severity_levels - {classify_error(e)}",
            })
        return results, total_checked, compliant, non_compliant, skipped

    status, plan_tier, evidence = evaluate_severity_levels(severity_levels)

    if status == "COMPLIANT":
        compliant += 1
    else:
        non_compliant += 1

    results.append({
        "AccountId": account_id,
        "DetectedPlanTier": plan_tier,
        "Status": status,
        "Evidence": evidence,
    })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"support_plan_premium_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "AccountId", "DetectedPlanTier", "Status", "Evidence"]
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