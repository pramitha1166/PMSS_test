variable "name_prefix" {
  type        = string
  description = "Prefix for all secrets (e.g. pmss-prod)."
}

variable "tags" {
  type    = map(string)
  default = {}
}
