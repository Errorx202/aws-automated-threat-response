"""
guardduty-auto-remediation
--------------------------
Triggered by an EventBridge rule whenever GuardDuty raises a finding at or
above MIN_SEVERITY. The function:

  1. Parses the GuardDuty finding to identify the affected resource.
  2. If the resource is an EC2 instance, isolates it by swapping its
     security group to a locked-down "quarantine" security group
     (no inbound / outbound rules) - this stops the instance from
     communicating with an attacker (C2) or spreading laterally,
     while keeping it running for forensic investigation.
  3. Tags the instance with incident metadata (finding ID, timestamp).
  4. Publishes a human-readable alert to an SNS topic so the SOC team
     is notified immediately.
  5. Updates the finding in Security Hub as "NOTIFIED" so analysts can
     see that automated containment has already occurred.

Environment variables (set by Terraform):
  QUARANTINE_SG_ID  - security group ID with zero ingress/egress rules
  SNS_TOPIC_ARN     - SNS topic to publish alerts to
  MIN_SEVERITY      - informational only, filtering already happens in EventBridge
"""

import json
import os
import logging
from datetime import datetime, timezone

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

ec2 = boto3.client("ec2")
sns = boto3.client("sns")
securityhub = boto3.client("securityhub")

QUARANTINE_SG_ID = os.environ["QUARANTINE_SG_ID"]
SNS_TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]


def lambda_handler(event, context):
    logger.info("Received event: %s", json.dumps(event))

    detail = event.get("detail", {})
    finding_id = detail.get("id", "unknown")
    finding_type = detail.get("type", "Unknown finding type")
    severity = detail.get("severity", 0)
    title = detail.get("title", "GuardDuty finding")

    instance_id = _extract_instance_id(detail)

    if not instance_id:
        logger.info("No EC2 instance associated with this finding (id=%s). "
                    "Skipping isolation, sending notification only.", finding_id)
        _notify(finding_id, finding_type, severity, title, instance_id=None, isolated=False)
        return _response(200, "Notified only - no EC2 resource in finding")

    try:
        _isolate_instance(instance_id, finding_id)
        isolated = True
    except Exception as exc:  # noqa: BLE001 - want to always notify even on failure
        logger.error("Failed to isolate instance %s: %s", instance_id, exc)
        isolated = False

    _notify(finding_id, finding_type, severity, title, instance_id, isolated)
    _update_security_hub(finding_id)

    return _response(200, f"Processed finding {finding_id}, isolated={isolated}")


def _extract_instance_id(detail):
    """GuardDuty nests the affected resource under detail.resource.*"""
    resource = detail.get("resource", {})
    instance_details = resource.get("instanceDetails", {})
    return instance_details.get("instanceId")


def _isolate_instance(instance_id, finding_id):
    """Swap the instance's security groups to the locked-down quarantine SG."""
    logger.info("Isolating instance %s (finding %s)", instance_id, finding_id)

    ec2.modify_instance_attribute(
        InstanceId=instance_id,
        Groups=[QUARANTINE_SG_ID],
    )

    ec2.create_tags(
        Resources=[instance_id],
        Tags=[
            {"Key": "IncidentStatus", "Value": "ISOLATED"},
            {"Key": "GuardDutyFindingId", "Value": finding_id},
            {"Key": "IsolatedAt", "Value": datetime.now(timezone.utc).isoformat()},
        ],
    )

    logger.info("Instance %s moved to quarantine SG %s", instance_id, QUARANTINE_SG_ID)


def _notify(finding_id, finding_type, severity, title, instance_id, isolated):
    action_taken = (
        f"Instance {instance_id} automatically isolated (quarantine SG applied)."
        if isolated
        else "No automated action taken - manual investigation required."
    )

    message = (
        f"GuardDuty Security Alert\n"
        f"-------------------------\n"
        f"Title:        {title}\n"
        f"Finding Type: {finding_type}\n"
        f"Severity:     {severity}\n"
        f"Finding ID:   {finding_id}\n"
        f"Resource:     {instance_id or 'N/A'}\n\n"
        f"Action Taken: {action_taken}\n"
    )

    sns.publish(
        TopicArn=SNS_TOPIC_ARN,
        Subject=f"[GuardDuty] {title[:80]}",
        Message=message,
    )
    logger.info("SNS alert published for finding %s", finding_id)


def _update_security_hub(finding_id):
    """Best-effort update; Security Hub finding ARNs differ from GuardDuty IDs
    in real deployments, so this looks up the matching finding first."""
    try:
        findings = securityhub.get_findings(
            Filters={"Id": [{"Value": finding_id, "Comparison": "EQUALS"}]}
        ).get("Findings", [])

        if not findings:
            logger.info("No matching Security Hub finding for %s (may not be forwarded yet)", finding_id)
            return

        finding = findings[0]
        securityhub.batch_update_findings(
            FindingIdentifiers=[
                {"Id": finding["Id"], "ProductArn": finding["ProductArn"]}
            ],
            Note={"Text": "Auto-remediated by Lambda: instance isolated.", "UpdatedBy": "guardduty-auto-remediation"},
            Workflow={"Status": "NOTIFIED"},
        )
        logger.info("Security Hub finding %s marked as NOTIFIED", finding_id)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not update Security Hub for finding %s: %s", finding_id, exc)


def _response(status_code, message):
    return {"statusCode": status_code, "body": json.dumps({"message": message})}
