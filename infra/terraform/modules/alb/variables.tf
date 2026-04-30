variable "name" {
  type = string
}

variable "vpc_id" {
  type = string
}

variable "subnet_ids" {
  type = list(string)
}

variable "domain" {
  type        = string
  description = "FQDN that the ALB serves (e.g. pmss.example.bank)."
}

variable "zone_id" {
  type        = string
  description = "Route53 hosted zone ID for DNS validation."
}

variable "tags" {
  type    = map(string)
  default = {}
}
