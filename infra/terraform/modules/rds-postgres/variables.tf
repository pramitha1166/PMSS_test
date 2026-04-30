variable "identifier" {
  type = string
}

variable "database_name" {
  type    = string
  default = "pmss"
}

variable "username" {
  type    = string
  default = "pmss"
}

variable "password_secret_arn" {
  type        = string
  description = "Secrets Manager ARN holding the DB password (plaintext)."
}

variable "instance_class" {
  type    = string
  default = "db.m6i.large"
}

variable "allocated_storage" {
  type    = number
  default = 100
}

variable "vpc_security_group_ids" {
  type = list(string)
}

variable "db_subnet_group_name" {
  type = string
}

variable "kms_key_arn" {
  type = string
}

variable "backup_retention_days" {
  type    = number
  default = 7
}

variable "tags" {
  type    = map(string)
  default = {}
}
