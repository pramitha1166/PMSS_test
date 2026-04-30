output "kms_key_arn" {
  value = aws_kms_key.this.arn
}

output "db_password_secret_arn" {
  value = aws_secretsmanager_secret.db_password.arn
}

output "jwt_signing_key_secret_arn" {
  value = aws_secretsmanager_secret.jwt_signing_key.arn
}

output "config_signing_key_secret_arn" {
  value = aws_secretsmanager_secret.config_signing_key.arn
}

output "audit_log_salt_secret_arn" {
  value = aws_secretsmanager_secret.audit_log_salt.arn
}

output "hmac_salt_secret_arn" {
  value = aws_secretsmanager_secret.hmac_salt.arn
}
