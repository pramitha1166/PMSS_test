terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.40"
    }
  }
}

resource "aws_kms_key" "this" {
  description             = "PMSS CMK — envelope encryption for Secrets / RDS / Redis / MSK"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  tags                    = var.tags
}

resource "aws_kms_alias" "this" {
  name          = "alias/${var.name_prefix}"
  target_key_id = aws_kms_key.this.key_id
}

resource "aws_secretsmanager_secret" "db_password" {
  name        = "${var.name_prefix}/db-password"
  description = "PostgreSQL password for PMSS"
  kms_key_id  = aws_kms_key.this.arn
  tags        = var.tags
}

resource "aws_secretsmanager_secret" "jwt_signing_key" {
  name        = "${var.name_prefix}/jwt-signing-key"
  description = "PMSS JWT signing key (EC P-256 PEM)"
  kms_key_id  = aws_kms_key.this.arn
  tags        = var.tags
}

resource "aws_secretsmanager_secret" "config_signing_key" {
  name        = "${var.name_prefix}/config-signing-key"
  description = "PMSS config signing key (EC P-256 PEM)"
  kms_key_id  = aws_kms_key.this.arn
  tags        = var.tags
}

resource "aws_secretsmanager_secret" "audit_log_salt" {
  name        = "${var.name_prefix}/audit-log-salt"
  description = "HMAC salt for audit log chain"
  kms_key_id  = aws_kms_key.this.arn
  tags        = var.tags
}

resource "aws_secretsmanager_secret" "hmac_salt" {
  name        = "${var.name_prefix}/hmac-salt"
  description = "HMAC salt for ThreatEvent signatures"
  kms_key_id  = aws_kms_key.this.arn
  tags        = var.tags
}
