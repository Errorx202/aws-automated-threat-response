output "guardduty_detector_id" {
  description = "ID of the GuardDuty detector"
  value       = aws_guardduty_detector.main.id
}

output "quarantine_sg_id" {
  description = "Security Group ID used to isolate compromised instances"
  value       = aws_security_group.quarantine.id
}

output "sns_topic_arn" {
  description = "SNS topic ARN for security alerts"
  value       = aws_sns_topic.security_alerts.arn
}

output "lambda_function_name" {
  description = "Name of the auto-remediation Lambda function"
  value       = aws_lambda_function.remediation.function_name
}

output "eventbridge_rule_name" {
  description = "EventBridge rule that routes GuardDuty findings to Lambda"
  value       = aws_cloudwatch_event_rule.guardduty_findings.name
}
