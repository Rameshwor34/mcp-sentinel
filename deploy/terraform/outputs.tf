output "kms_key_arn" {
  value = aws_kms_key.sentinel_cmk.arn
}

output "audit_worm_bucket" {
  value = aws_s3_bucket.audit_worm.id
}

output "gateway_iam_role_arn" {
  value = aws_iam_role.gateway_role.arn
}

output "signing_secret_arn" {
  value = aws_secretsmanager_secret.signing_key.arn
}
