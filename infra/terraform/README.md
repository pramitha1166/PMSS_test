# PMSS Terraform — On-Prem / Cloud Reference

This skeleton provisions the infrastructure PMSS needs on AWS. Each module is
deliberately small and portable — a bank ops team running on Azure or GCP can
swap the provider blocks and keep the same variable surface.

## Directory layout

```
terraform/
  modules/
    eks-cluster/         # K8s control plane + worker nodes
    rds-postgres/        # Managed Postgres 16 (encryption + PITR)
    elasticache-redis/   # Managed Redis 7
    msk-kafka/           # Managed Kafka 3.7
    secrets/             # KMS CMKs + Secrets Manager entries
    alb/                 # Application Load Balancer + ACM cert
  environments/
    prod/                # Composition: wires modules for a single tenant
```

## Prerequisites (no Terraform expertise required)

1. Install Terraform 1.7+:
   - macOS: `brew install terraform`
   - Linux: https://developer.hashicorp.com/terraform/downloads
2. Install AWS CLI and `aws configure` with an admin account (or assume-role).
3. Create an S3 bucket + DynamoDB table for remote state (one-time):
   ```
   aws s3 mb s3://<bank>-pmss-tfstate --region ap-south-1
   aws dynamodb create-table --table-name pmss-tflock \
     --attribute-definitions AttributeName=LockID,AttributeType=S \
     --key-schema AttributeName=LockID,KeyType=HASH \
     --billing-mode PAY_PER_REQUEST --region ap-south-1
   ```

## Step-by-step (first install)

```bash
cd environments/prod
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars — set tenant_id, domain, region, cidr blocks.

terraform init
terraform plan   -out=pmss.plan
terraform apply  pmss.plan
```

Typical runtime: 20-30 minutes (EKS cluster is the slow part).

When it finishes, outputs include:
- `eks_kubeconfig_command` — run this to populate `~/.kube/config`
- `rds_endpoint`, `redis_endpoint`, `kafka_bootstrap_brokers`
- `jwt_signing_key_secret_arn`, `config_signing_key_secret_arn`
- `alb_dns_name` — point your CNAME here.

Then hand off to `../../../runbooks/DEPLOYMENT.md` step 4 (Helm install).

## Portability

Every module has:
- `variables.tf` — all inputs a bank's cloud architect would tweak.
- `main.tf` — AWS resources.
- `outputs.tf` — everything the next module / Helm chart needs.

For Azure / GCP: replace `main.tf` with equivalent provider blocks. The
variable surface and outputs remain the same so nothing downstream changes.
