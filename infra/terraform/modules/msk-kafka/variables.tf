variable "cluster_name" {
  type = string
}

variable "kafka_version" {
  type    = string
  default = "3.7.x"
}

variable "number_of_broker_nodes" {
  type    = number
  default = 3
}

variable "broker_instance_type" {
  type    = string
  default = "kafka.m7g.large"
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

variable "storage_gib" {
  type    = number
  default = 100
}

variable "tags" {
  type    = map(string)
  default = {}
}
