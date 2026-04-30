variable "name" {
  type = string
}

variable "node_type" {
  type    = string
  default = "cache.m6g.large"
}

variable "num_cache_clusters" {
  type    = number
  default = 2
}

variable "subnet_ids" {
  type = list(string)
}

variable "security_group_ids" {
  type = list(string)
}

variable "kms_key_arn" {
  type = string
}

variable "tags" {
  type    = map(string)
  default = {}
}
