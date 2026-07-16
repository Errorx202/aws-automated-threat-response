terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# ---------------------------------------------------------------------------
# 1. GuardDuty Detector - continuous threat detection across the account
# ---------------------------------------------------------------------------
resource "aws_guardduty_detector" "main" {
  enable = true

  datasources {
    s3_logs {
      enable = true
    }
    kubernetes {
      audit_logs {
        enable = true
      }
    }
    malware_protection {
      scan_ec2_instance_with_findings {
        ebs_volumes {
          enable = true
        }
      }
    }
  }

  tags = {
    Project     = "automated-threat-response"
    Environment = var.environment
  }
}

# ---------------------------------------------------------------------------
# 2. Quarantine Security Group - no inbound/outbound rules (network isolation)
# ---------------------------------------------------------------------------
resource "aws_security_group" "quarantine" {
  name        = "quarantine-sg"
  description = "Isolates compromised instances - no ingress or egress allowed"
  vpc_id      = var.quarantine_vpc_id

  tags = {
    Name    = "quarantine-sg"
    Purpose = "incident-isolation"
  }
}

# ---------------------------------------------------------------------------
# 3. SNS Topic - notifies SOC / security team of incidents
# ---------------------------------------------------------------------------
resource "aws_sns_topic" "security_alerts" {
  name = "guardduty-security-alerts"
}

resource "aws_sns_topic_subscription" "email_alert" {
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ---------------------------------------------------------------------------
# 4. IAM Role for the Remediation Lambda
# ---------------------------------------------------------------------------
resource "aws_iam_role" "lambda_remediation_role" {
  name = "guardduty-remediation-lambda-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action    = "sts:AssumeRole"
        Effect    = "Allow"
        Principal = { Service = "lambda.amazonaws.com" }
      }
    ]
  })
}

resource "aws_iam_role_policy" "lambda_remediation_policy" {
  name = "guardduty-remediation-policy"
  role = aws_iam_role.lambda_remediation_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EC2Isolation"
        Effect = "Allow"
        Action = [
          "ec2:DescribeInstances",
          "ec2:ModifyInstanceAttribute",
          "ec2:CreateSnapshot",
          "ec2:DescribeSnapshots",
          "ec2:CreateTags"
        ]
        Resource = "*"
      },
      {
        Sid    = "IAMContainment"
        Effect = "Allow"
        Action = [
          "iam:AttachUserPolicy",
          "iam:PutUserPolicy",
          "iam:ListAttachedUserPolicies"
        ]
        Resource = "*"
      },
      {
        Sid    = "Notify"
        Effect = "Allow"
        Action = ["sns:Publish"]
        Resource = aws_sns_topic.security_alerts.arn
      },
      {
        Sid    = "Logging"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:*:*:*"
      },
      {
        Sid    = "SecurityHubUpdate"
        Effect = "Allow"
        Action = [
          "securityhub:BatchUpdateFindings",
          "securityhub:GetFindings"
        ]
        Resource = "*"
      }
    ]
  })
}

# ---------------------------------------------------------------------------
# 5. Lambda Function - automated remediation logic
# ---------------------------------------------------------------------------
data "archive_file" "lambda_zip" {
  type        = "zip"
  source_file = "${path.module}/../lambda/remediate.py"
  output_path = "${path.module}/build/remediate.zip"
}

resource "aws_lambda_function" "remediation" {
  function_name    = "guardduty-auto-remediation"
  filename         = data.archive_file.lambda_zip.output_path
  source_code_hash = data.archive_file.lambda_zip.output_base64sha256
  handler          = "remediate.lambda_handler"
  runtime          = "python3.12"
  timeout          = 30
  role             = aws_iam_role.lambda_remediation_role.arn

  environment {
    variables = {
      QUARANTINE_SG_ID = aws_security_group.quarantine.id
      SNS_TOPIC_ARN    = aws_sns_topic.security_alerts.arn
      MIN_SEVERITY     = var.min_severity
    }
  }

  tags = {
    Project = "automated-threat-response"
  }
}

# ---------------------------------------------------------------------------
# 6. EventBridge Rule - routes GuardDuty findings to the Lambda
# ---------------------------------------------------------------------------
resource "aws_cloudwatch_event_rule" "guardduty_findings" {
  name        = "guardduty-high-severity-findings"
  description = "Triggers remediation Lambda on GuardDuty findings above threshold severity"

  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", var.min_severity] }]
    }
  })
}

resource "aws_cloudwatch_event_target" "invoke_lambda" {
  rule      = aws_cloudwatch_event_rule.guardduty_findings.name
  target_id = "guardduty-remediation-lambda"
  arn       = aws_lambda_function.remediation.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediation.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.guardduty_findings.arn
}

# ---------------------------------------------------------------------------
# 7. Security Hub - aggregates findings for a single-pane-of-glass view
# ---------------------------------------------------------------------------
resource "aws_securityhub_account" "main" {}
