# AWS Automated Threat Detection & Incident Response

Serverless security automation pipeline that detects threats in real time using **Amazon GuardDuty** and automatically contains compromised EC2 instances using **Lambda** — cutting incident response time from hours (manual SOC triage) to seconds.

## Problem it solves

In a traditional SOC workflow, an analyst has to notice an alert, investigate it, and manually isolate the affected resource. That gap between detection and containment is exactly when an attacker does the most damage (data exfiltration, lateral movement, C2 communication). This project closes that gap with automated, policy-driven remediation while still keeping a human in the loop via instant notifications.

## Architecture

```
 ┌────────────────┐      finding       ┌──────────────────┐
 │  Amazon         │ ─────────────────▶│   EventBridge     │
 │  GuardDuty      │  (severity >= 7)  │   Rule            │
 └────────────────┘                    └─────────┬─────────┘
                                                  │ invokes
                                                  ▼
                                        ┌───────────────────┐
                                        │   Lambda           │
                                        │ (remediate.py)      │
                                        └─────────┬──────────┘
                              ┌────────────────────┼────────────────────┐
                              ▼                    ▼                    ▼
                  ┌────────────────────┐ ┌──────────────────┐ ┌──────────────────┐
                  │ EC2: swap to        │ │ SNS: email/Slack │ │ Security Hub:     │
                  │ quarantine SG       │ │ alert to SOC      │ │ mark as NOTIFIED  │
                  │ (isolate instance)  │ │ team              │ │                    │
                  └────────────────────┘ └──────────────────┘ └──────────────────┘
```

**Flow:**
1. GuardDuty continuously analyzes VPC Flow Logs, DNS logs, CloudTrail, and S3 data events for malicious activity (e.g., a compromised EC2 instance talking to a known C2 server, port scanning, credential exfiltration).
2. Findings above a configurable severity threshold are routed by an **EventBridge** rule straight to a **Lambda** function — no polling, near-instant trigger.
3. Lambda identifies the affected EC2 instance and swaps its security group to a locked-down **quarantine security group** (zero inbound/outbound rules), stopping the threat from spreading while preserving the instance for forensic analysis.
4. An **SNS** notification is sent immediately to the SOC team/email with the finding details and action taken.
5. The finding is updated in **Security Hub**, giving analysts a single-pane-of-glass view of what was auto-remediated vs. what needs manual review.

## Tech stack

| Layer | Service |
|---|---|
| Threat detection | Amazon GuardDuty |
| Event routing | Amazon EventBridge |
| Remediation logic | AWS Lambda (Python 3.12) |
| Notification | Amazon SNS |
| Findings aggregation | AWS Security Hub |
| Infrastructure as Code | Terraform |

## Repository structure

```
aws-threat-response/
├── terraform/
│   ├── main.tf          # GuardDuty, EventBridge, Lambda, SNS, IAM, Security Hub
│   ├── variables.tf      # configurable inputs (region, severity threshold, email)
│   └── outputs.tf        # resource IDs/ARNs after deployment
├── lambda/
│   └── remediate.py      # auto-isolation + notification logic
└── docs/
    └── README.md
```

## Deployment

**Prerequisites:** AWS account with GuardDuty enable-able, an existing VPC, Terraform >= 1.5, AWS CLI configured.

```bash
cd terraform
terraform init
terraform plan -var="quarantine_vpc_id=vpc-xxxxxxxx" -var="alert_email=you@example.com"
terraform apply -var="quarantine_vpc_id=vpc-xxxxxxxx" -var="alert_email=you@example.com"
```

After apply, confirm the SNS email subscription (check inbox), then trigger GuardDuty's built-in sample findings (Console → GuardDuty → Settings → Generate sample findings) to see the full pipeline fire end-to-end.

### Cleanup
```bash
terraform destroy
```

## Design decisions / trade-offs

- **Security-group swap over instance termination**: preserves the instance and its memory/disk state for forensic investigation instead of destroying evidence.
- **EventBridge over Lambda-polling GuardDuty**: event-driven, near-zero latency, no wasted invocations.
- **Severity threshold is configurable**: lets teams tune false-positive tolerance (e.g., only auto-isolate on High severity, notify-only on Medium/Low).
- **Security Hub integration**: avoids "automation black box" — every auto-action is visible and auditable alongside manual findings.

## Possible extensions
- Slack/MS Teams webhook instead of (or in addition to) SNS email
- Step Functions for multi-stage response (snapshot → isolate → notify → ticket in Jira)
- Auto-revoke IAM credentials if the finding involves a compromised access key
- CloudWatch dashboard for MTTR (mean time to remediate) metrics

---

### Resume bullet points (copy-paste ready)

**AWS Automated Threat Detection & Incident Response**
- Built a serverless SOAR-style pipeline using GuardDuty, EventBridge, and Lambda to automatically detect and contain compromised EC2 instances within seconds of a threat being identified.
- Designed IAM least-privilege policies and a network-isolation strategy (quarantine security groups) to contain threats without destroying forensic evidence.
- Integrated Security Hub and SNS to give SOC analysts real-time visibility into both automated and manual remediation actions.
- Provisioned the entire pipeline as Infrastructure as Code using Terraform for repeatable, auditable deployments.
