terraform {
  required_version = ">= 1.7"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.40"
    }
  }

  # Uncomment and set after creating state bucket + lock table.
  # backend "s3" {
  #   bucket         = "<bank>-pmss-tfstate"
  #   key            = "pmss/prod/terraform.tfstate"
  #   region         = "ap-south-1"
  #   dynamodb_table = "pmss-tflock"
  #   encrypt        = true
  # }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = merge(var.tags, {
      Tenant      = var.tenant_id
      Environment = var.environment
    })
  }
}

locals {
  name_prefix = "pmss-${var.tenant_id}-${var.environment}"
}

module "secrets" {
  source      = "../../modules/secrets"
  name_prefix = local.name_prefix
  tags        = var.tags
}

module "eks" {
  source            = "../../modules/eks-cluster"
  cluster_name      = local.name_prefix
  vpc_id            = var.vpc_id
  subnet_ids        = var.private_subnet_ids
  kms_key_arn       = module.secrets.kms_key_arn
  node_desired_size = 3
  node_min_size     = 3
  node_max_size     = 10
  tags              = var.tags
}

module "rds" {
  source                 = "../../modules/rds-postgres"
  identifier             = local.name_prefix
  password_secret_arn    = module.secrets.db_password_secret_arn
  vpc_security_group_ids = var.db_security_group_ids
  db_subnet_group_name   = var.db_subnet_group_name
  kms_key_arn            = module.secrets.kms_key_arn
  backup_retention_days  = 7
  tags                   = var.tags
}

module "redis" {
  source             = "../../modules/elasticache-redis"
  name               = local.name_prefix
  subnet_ids         = var.private_subnet_ids
  security_group_ids = var.cache_security_group_ids
  kms_key_arn        = module.secrets.kms_key_arn
  tags               = var.tags
}

module "kafka" {
  source             = "../../modules/msk-kafka"
  cluster_name       = local.name_prefix
  subnet_ids         = var.private_subnet_ids
  security_group_ids = var.kafka_security_group_ids
  kms_key_arn        = module.secrets.kms_key_arn
  tags               = var.tags
}

module "alb" {
  source     = "../../modules/alb"
  name       = local.name_prefix
  vpc_id     = var.vpc_id
  subnet_ids = var.public_subnet_ids
  domain     = var.domain
  zone_id    = var.route53_zone_id
  tags       = var.tags
}
