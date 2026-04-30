# PMSS — First-Install Runbook

Audience: bank ops engineer with K8s + cloud fundamentals but no PMSS context.
Expected duration end-to-end: ~90 minutes (excluding Terraform cluster creation).

## 1. Prerequisites

You must have, before starting:

- A Kubernetes cluster (1.28+). Either:
  - AWS EKS provisioned via `infra/terraform/environments/prod` (recommended), or
  - An existing on-prem cluster (RKE2, OpenShift, etc.) with:
    - StorageClass capable of ReadWriteOnce PVs
    - Ingress controller (nginx-ingress, Contour, or Traefik)
    - cert-manager installed (for TLS)
    - Metrics Server and Prometheus Operator (for HPAs and ServiceMonitors)
- A reachable Postgres 16 endpoint, Redis 7 endpoint, Kafka 3.7 endpoint.
  Managed is strongly preferred (RDS / CloudSQL / AKV / MSK / Confluent).
- A domain name pointed at the cluster ingress (e.g. `pmss.acmebank.lk`).
- CLI tools on your workstation: `kubectl`, `helm 3.13+`, `openssl`, `jq`, `curl`.
- Container images for all PMSS services in a registry the cluster can pull from.

## 2. Prepare the namespace

```bash
kubectl create namespace pmss
kubectl label namespace pmss pod-security.kubernetes.io/enforce=restricted
```

## 3. Seed signing keys (CRITICAL)

PMSS uses two EC P-256 keys: one for JWT signing, one for signed policy bundles.
They MUST be generated on an air-gapped workstation (HSM preferred) and loaded
into the cluster via a Secret. NEVER check them into git.

### 3.1 Generate the keys

```bash
# On an air-gapped workstation
openssl ecparam -name prime256v1 -genkey -noout -out jwt-signing-key.pem
openssl ecparam -name prime256v1 -genkey -noout -out config-signing-key.pem
chmod 0400 *.pem
```

### 3.2 Load into Kubernetes

Option A — direct Secret (small ops teams, acceptable for pilot):

```bash
kubectl -n pmss create secret generic pmss-jwt-signing-key \
  --from-file=jwt-signing-key.pem
kubectl -n pmss create secret generic pmss-config-signing-key \
  --from-file=config-signing-key.pem
```

Option B — External Secrets Operator (recommended for production):

1. Install ESO: `helm repo add external-secrets https://charts.external-secrets.io && helm install external-secrets external-secrets/external-secrets -n external-secrets --create-namespace`
2. Configure a `ClusterSecretStore` pointing at Vault / AWS Secrets Manager.
3. Store the PEM contents at `pmss/jwt-signing-key` and `pmss/config-signing-key`.
4. Set `signingKeys.externalSecretsEnabled=true` in `values.production.yaml`.

### 3.3 Seed the other secrets

```bash
kubectl -n pmss create secret generic pmss-db-credentials \
  --from-literal=db-password="$(openssl rand -base64 32)"
kubectl -n pmss create secret generic pmss-redis-credentials \
  --from-literal=redis-password="$(openssl rand -base64 32)"
```

## 4. Configure TLS

If using cert-manager with Let's Encrypt:

```bash
kubectl apply -f - <<EOF
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata: { name: letsencrypt-prod }
spec:
  acme:
    email: security-ops@acmebank.lk
    server: https://acme-v02.api.letsencrypt.org/directory
    privateKeySecretRef: { name: letsencrypt-prod-account }
    solvers:
      - http01: { ingress: { class: nginx } }
EOF
```

## 5. Install the Helm chart

```bash
cd infra/helm

# Dry run — sanity check that templates render against your values
helm template pmss ./pmss \
  -f ./pmss/values.yaml \
  -f ./pmss/values.production.yaml \
  --namespace pmss

# Real install
helm install pmss ./pmss \
  -f ./pmss/values.yaml \
  -f ./pmss/values.production.yaml \
  --namespace pmss \
  --set secrets.dbPassword="$(kubectl -n pmss get secret pmss-db-credentials -o jsonpath='{.data.db-password}' | base64 -d)" \
  --set secrets.hmacSalt="$(openssl rand -hex 32)" \
  --set secrets.auditLogSalt="$(openssl rand -hex 32)"
```

Watch rollout:

```bash
kubectl -n pmss rollout status deployment/pmss-config-service --timeout=5m
kubectl -n pmss rollout status deployment/pmss-event-bus --timeout=5m
kubectl -n pmss rollout status deployment/pmss-auth-server --timeout=5m
# ...etc
```

## 6. Seed the first admin user

```bash
POD=$(kubectl -n pmss get pod -l app.kubernetes.io/component=console-api -o jsonpath='{.items[0].metadata.name}')
kubectl -n pmss exec $POD -- java -jar /app/app.jar \
  --pmss.bootstrap.admin-email=security-ops@acmebank.lk \
  --pmss.bootstrap.admin-temp-password="$(openssl rand -base64 24 | tee /tmp/pmss-admin-pw)" \
  --pmss.bootstrap.mode=create-admin
echo "Temporary admin password written to /tmp/pmss-admin-pw — log in and rotate immediately."
```

## 7. Post-install smoke test

```bash
DOMAIN=pmss.acmebank.lk

# 7.1 Health
curl -sf https://$DOMAIN/api/v1/policy/health && echo OK

# 7.2 Mint a token
TOKEN=$(curl -sf -X POST https://$DOMAIN/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"security-ops@acmebank.lk","password":"<from step 6>"}' \
  | jq -r .access_token)

# 7.3 Fetch default policy for a dummy app
curl -sf -H "Authorization: Bearer $TOKEN" \
  https://$DOMAIN/api/v1/policy/bootstrap.demo | jq .

# 7.4 Verify an audit entry was recorded
curl -sf -H "Authorization: Bearer $TOKEN" \
  "https://$DOMAIN/api/v1/admin/audit?limit=5" | jq .
```

If all four succeed, PMSS is live. Hand off the admin URL (`https://$DOMAIN/pmss`)
to the security team.

## 8. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Pods crash-loop with `REPLACE_ME_ON_DEPLOY` in logs | Secrets tripwire | Re-run `helm upgrade` with real `--set secrets.*` values. |
| 502 from ingress | Service not ready | `kubectl -n pmss describe pod <name>`; check readiness probe. |
| `SignatureException` in auth-server logs | JWT key missing or wrong format | Verify Secret `pmss-jwt-signing-key` contains a valid P-256 PEM. |
| Ingest rejects events with 403 | HMAC salt mismatch | Ensure SDK `hmacSalt` matches backend `pmss-hmac-salt`. |
