variable "environment" {
  type        = string
  description = "Deployment environment (dev, staging, prod)"
  default     = "prod"
}

variable "name_prefix" {
  type        = string
  description = "Resource name prefix"
  default     = "mcp-sentinel"
}

variable "audit_retention_days" {
  type        = number
  description = "WORM S3 Object Lock retention period in days (default 7 years)"
  default     = 2555
}

variable "kms_deletion_window_days" {
  type        = number
  default     = 30
}

variable "tags" {
  type = map(string)
  default = {
    Service   = "mcp-sentinel"
    ManagedBy = "terraform"
  }
}
