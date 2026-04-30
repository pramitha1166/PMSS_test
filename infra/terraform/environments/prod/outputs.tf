output "eks_cluster_name" {
  value = module.eks.cluster_name
}

output "eks_kubeconfig_command" {
  value = module.eks.kubeconfig_command
}

output "rds_endpoint" {
  value = module.rds.endpoint
}

output "redis_endpoint" {
  value = module.redis.primary_endpoint_address
}

output "kafka_bootstrap_brokers" {
  value = module.kafka.bootstrap_brokers_tls
}

output "jwt_signing_key_secret_arn" {
  value = module.secrets.jwt_signing_key_secret_arn
}

output "config_signing_key_secret_arn" {
  value = module.secrets.config_signing_key_secret_arn
}

output "alb_dns_name" {
  value = module.alb.alb_dns_name
}

output "certificate_arn" {
  value = module.alb.certificate_arn
}
