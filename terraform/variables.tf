variable "aws_region" {
  description = "AWS region to deploy the solution into"
  type        = string
  default     = "ap-south-1"
}

variable "alert_email" {
  description = "Email address to receive SNS incident alerts"
  type        = string
  default     = "prajapata740@gmail.com"
}

variable "min_severity" {
  description = "Minimum GuardDuty finding severity that triggers auto-remediation (0-8.9 = Low/Medium, 7+ = High)"
  type        = number
  default     = 7
}

variable "quarantine_vpc_id" {
  description = "VPC ID where the quarantine security group will be created"
  type        = string
}

variable "environment" {
  description = "Environment tag (e.g., dev, prod)"
  type        = string
  default     = "dev"
}
