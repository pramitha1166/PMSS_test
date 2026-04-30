# PMSS Monolith Deployment Runbook

Single-tenant / on-prem installation of PMSS using the merged backend JAR
(`pmss-backend`). This bundle replaces the four-service `docker-compose.prod.yml`
stack for customers that do not need horizontal scaling or Kafka/Redis.

## 1. Provision infrastructure

- 1 Linux VM (RHEL 9 / Ubuntu 22.04+), minimum **4 vCPU / 16 GB RAM / 100 GB SSD**.
- Install Docker 24+ and the Compose v2 plugin.
- Open firewall: inbound 443/tcp (Nginx). No direct exposure of 8080/3001.

## 2. Provision Postgres

Option A (recommended) - use a managed Postgres 16 instance, create DB `pmss`
and role `pmss` with an 80+ character password.

Option B - use the `postgres` service in `docker-compose.minimal.yml`
(fine for single-node, small deployments).

## 3. Key ceremony

```bash
sudo mkdir -p /etc/pmss/keys && cd /etc/pmss/keys

# RS256 JWT signing key used by console-api to sign activation tokens.
openssl genrsa -out jwt-signing-key.pem 3072
openssl rsa -in jwt-signing-key.pem -pubout -out jwt-signing-key.pub

# ECDSA P-256 key used to sign outbound policy responses (F3).
openssl ecparam -name prime256v1 -genkey -noout -out config-signing-key.pem
openssl ec -in config-signing-key.pem -pubout -out config-signing-key.pub

sudo chown -R 1000:1000 /etc/pmss/keys
sudo chmod 600 /etc/pmss/keys/*-key.pem
```

## 4. Configure environment

```bash
cat > /etc/pmss/.env <<'EOF'
POSTGRES_PASSWORD=<strong-random-80char>
PMSS_KEYS_DIR=/etc/pmss/keys
PMSS_JWT_SECRET=<32+ char random>
PMSS_HMAC_KEY=<32+ char random>
PMSS_API_KEY=<32+ char random>
EOF
chmod 600 /etc/pmss/.env
```

## 5. Build and launch

```bash
cd /opt/pmss
docker compose --env-file /etc/pmss/.env -f docker-compose.minimal.yml build
docker compose --env-file /etc/pmss/.env -f docker-compose.minimal.yml up -d
```

## 6. Verify

```bash
curl -k https://pmss.bank.internal/actuator/health
# expected: {"status":"UP", ...}
```

## 7. Seed first admin user

```bash
docker exec -it pmss-backend \
    curl -XPOST http://localhost:8080/api/v1/auth/seed \
    -H 'Content-Type: application/json' \
    -d '{"email":"admin@bank.internal","password":"<temporary>"}'
```

Then log in at `https://pmss.bank.internal/pmss/login` and rotate the password.

## 8. Observability

- Prometheus scrape endpoint: `/actuator/prometheus` (behind Nginx + auth).
- Logs are written to `/app/logs/pmss-backend.log` inside the container and
  are tailable via `docker logs pmss-backend`.

## 9. Backup / restore

- Postgres: `pg_dump -Fc pmss > pmss-$(date +%Y%m%d).dump` nightly.
- Keys: snapshot `/etc/pmss/keys/` to offline storage after the key ceremony.

## 10. Upgrade

```bash
docker compose --env-file /etc/pmss/.env -f docker-compose.minimal.yml pull
docker compose --env-file /etc/pmss/.env -f docker-compose.minimal.yml up -d
```

Rollback: redeploy the previous image tag - DB migrations are backwards-compatible
within a major version.
