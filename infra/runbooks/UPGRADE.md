# PMSS — Rolling Upgrade & Rollback

## Pre-flight

1. Read the release notes for the target version. Every release documents:
   - DB migration presence + expected duration
   - `schema_version` bumps for `ThreatEvent` (see `shared/schemas/`)
   - Breaking API changes
2. Confirm you have a fresh Postgres snapshot (`aws rds create-db-snapshot` or manual `pg_dump`).
3. Confirm the signing keys in Secrets have NOT been rotated in the last 24h
   (tokens minted with the old key must still verify during the rollout window).

## Rolling upgrade

```bash
# Fetch latest values (in case defaults changed)
helm show values ./pmss > /tmp/new-defaults.yaml

# Upgrade with atomic + wait — rolls back automatically on failure
helm upgrade pmss ./pmss \
  -f ./pmss/values.yaml \
  -f ./pmss/values.production.yaml \
  --namespace pmss \
  --atomic \
  --wait \
  --timeout 15m
```

Helm upgrade order (k8s handles this concurrently):

1. ConfigMap + Secret updated.
2. Deployments updated one pod at a time (`maxSurge=1`, `maxUnavailable=0`).
3. HPAs re-apply.
4. Ingress routes refresh (if changed).

Readiness probes gate traffic — new pods receive traffic only when
`/actuator/health/readiness` returns 200.

## DB migrations

PMSS uses Flyway embedded in each service. Migrations run at container start.

- If a migration fails, the pod stays in `CrashLoopBackOff`. `--atomic` will roll
  the deployment back. The DB is left in whatever state the partial migration
  reached.
- Recovery: restore the pre-upgrade snapshot OR manually correct the `flyway_schema_history`
  table and re-apply. DO NOT run multiple services' migrations in parallel during
  recovery — run one at a time by scaling the others to 0.

## Rollback

```bash
helm history pmss -n pmss
helm rollback pmss <previous-revision> -n pmss --wait
```

If DB schema is incompatible with the previous image:

```bash
# 1. Scale all PMSS deployments to zero
kubectl -n pmss scale deploy -l app.kubernetes.io/part-of=pmss --replicas=0

# 2. Restore Postgres from the pre-upgrade snapshot
aws rds restore-db-instance-from-db-snapshot ...

# 3. Scale back up
helm rollback pmss <previous-revision> -n pmss --wait
```

## Canary upgrade (optional, bigger tenants)

```bash
# Deploy the new version as a second release, then shift ingress weight.
helm install pmss-canary ./pmss -n pmss \
  --set services.configService.replicaCount=1 \
  --set ingress.enabled=false
# Manually route 5% of traffic via ingress annotations, watch metrics for 30 min.
```
