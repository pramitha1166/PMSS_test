variable "tenant_id" {
  type        = string
  description = "Short tenant identifier (e.g. acmebank). Used in resource names."
}

variable "environment" {
  type    = string
  default = "prod"
}

variable "region" {
  type    = string
  default = "ap-south-1"
}

variable "domain" {
  type        = string
  description = "FQDN for PMSS API (e.g. pmss.acmebank.lk)."
}

variable "route53_zone_id" {
  type = string
}

variable "vpc_id" {
  type = string
}

variable "private_subnet_ids" {
  type = list(string)
}

variable "public_subnet_ids" {
  type = list(string)
}

variable "db_subnet_group_name" {
  type = string
}

variable "db_security_group_ids" {
  type = list(string)
}

variable "cache_security_group_ids" {
  type = list(string)
}

variable "kafka_security_group_ids" {
  type = list(string)
}

variable "tags" {
  type = map(string)
  default = {
    Project   = "PMSS"
    ManagedBy = "Terraform"
  }
}
