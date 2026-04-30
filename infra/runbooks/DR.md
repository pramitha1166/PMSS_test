# PMSS — Disaster Recovery

## Targets

| Metric | Target | Notes |
|---|---|---|
| RPO (Postgres) | 5 min | Continuous WAL archive to S3 + PITR enabled. |
| RPO (Kafka)    | 1 min | MSK cross-AZ replication; topic RF=3. |
| RTO            | 1 hour | From declaration to read-write traffic restored. |
| Signing-key loss | 0 tolerance | Keys MUST be escrowed in HSM / KMS with offline backup. |

## Backup locations

| Asset | Primary | Secondary |
|---|---|---|
| Postgres automated snapshots | RDS (7-day retention) | Cross-region copy in DR region |
| Postgres logical dumps | S3 `s3://<bank>-pmss-backups/pg/` daily | Glacier after 30d |
| JWT + config signing keys | AWS Secrets Manager | Offline HSM print-out (2 of 3 shares) |
| Audit log (Postgres `audit_log` table) | RDS | Streamed to S3 WORM bucket |
| Helm values.production.yaml | git (infra repo, encrypted) | — |
| Grafana dashboards | git (infra repo) | — |

## Scenario 1 — Postgres corruption / deletion

1. Declare incident. Page on-call.
2. Scale backend deployments to zero to halt writes:
   ```
   kubectl -n pmss scale deploy -l app.kubernetes.io/part-of=pmss --replicas=0
   ```
3. Restore from the latest automated snapshot OR PITR to 5 min before incident:
   ```
   aws rds restore-db-instance-to-point-in-time \
     --source-db-instance-identifier pmss-prod \
     --target-db-instance-identifier pmss-prod-restore \
     --restore-time 2026-04-21T08:45:00Z
   ```
4. Update `externalDatabase.host` in values and `helm upgrade`.
5. Re-point `pmss-db-credentials` Secret if the password changed.
6. Scale deployments back up: `kubectl -n pmss scale deploy ... --replicas=3`.
7. Run audit-log chain verification:
   ```
   kubectl -n pmss exec deploy/pmss-console-api -- /app/scripts/verify-audit-chain.sh
   ```

## Scenario 2 — Complete cluster loss

1. Re-run `terraform apply` in the DR region (pre-warmed, state replicated).
2. Restore Postgres from the cross-region snapshot.
3. Restore Secrets from the cross-region Secrets Manager replica (or manually
   re-enter signing keys from the offline HSM escrow).
4. `helm install pmss ./pmss -f values.dr.yaml` (same as prod except region).
5. Update DNS CNAME to the DR ALB.
6. Smoke-test per `DEPLOYMENT.md` section 7.

## Scenario 3 — Signing key compromise

See `docs/security/COMPROMISE_RESPONSE.md`. Ops-side actions:

1. Generate new keys (see DEPLOYMENT.md §3.1).
2. Rotate the Secret values. ESO refresh picks them up; otherwise restart all pods:
   ```
   kubectl -n pmss rollout restart deploy -l app.kubernetes.io/part-of=pmss
   ```
3. Revoke all outstanding tokens by bumping `PMSS_JWT_KEY_ID` in ConfigMap.
4. Notify integrated apps that a forced re-auth is required.

## Integrity verification after restore

Always run BEFORE opening traffic:

1. Audit log chain: `verify-audit-chain.sh` (hash chain must be unbroken end-to-end).
2. Config signature: `curl /api/v1/policy/bootstrap.demo | jq .signature` and verify with `config-signing-key.pem`.
3. Event ingest HMAC: replay a canned test event and confirm ingestion + 200.

Any failure blocks cutover — escalate to security team.
