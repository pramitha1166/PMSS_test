# PMSS — On-Call Incident Response

Security-side compromise playbook: see `docs/security/COMPROMISE_RESPONSE.md`
(covers key compromise, supply-chain injection, rogue admin account). This doc
covers ops-side operational incidents.

## First 5 minutes

1. Acknowledge the page. Join the incident channel.
2. Status page: update to "investigating".
3. Classify severity:
   - **SEV1** — customer traffic impacted or signing key suspected compromised.
   - **SEV2** — degraded (p99 > 5x baseline, error rate > 1%).
   - **SEV3** — a single service replica unhealthy; auto-recovery in progress.

## Common incidents

### I-01 Pod crash-loop after deploy

```bash
kubectl -n pmss get pods
kubectl -n pmss logs <pod> --previous
kubectl -n pmss describe pod <pod>
```

Likely: missing / malformed Secret, DB migration failure, wrong image tag.
Action: `helm rollback pmss <previous> -n pmss --wait`.

### I-02 Ingress returns 502

```bash
kubectl -n pmss get endpoints
kubectl -n pmss get svc
```

If Service has no endpoints: pod readiness probes failing. See I-01.
If Service has endpoints but ingress still 502: restart the ingress controller.

### I-03 Postgres failover

Managed DB (RDS/CloudSQL) auto-fails-over. App side:

```bash
# Force reconnection — HikariCP doesn't always recover transparently
kubectl -n pmss rollout restart deploy -l app.kubernetes.io/part-of=pmss
```

### I-04 Kafka lag spike

Check consumer lag:

```bash
kubectl -n pmss exec deploy/pmss-event-bus -- \
  kafka-consumer-groups.sh --bootstrap-server $KAFKA --describe --all-groups
```

If a single partition is lagging: restart that consumer's pod.
If ALL lagging: scale event-bus HPA max and investigate ingress rate.

### I-05 JWT issuance rate drops to zero

- Check auth-server logs for `SignatureException`.
- Verify Secret `pmss-jwt-signing-key` exists and pod has mounted it:
  `kubectl -n pmss exec <auth-pod> -- ls -la /var/lib/pmss/`.
- If Secret was accidentally deleted, restore from ESO / Vault. DO NOT generate a
  new key without coordinating SDK-side rotation (clients will reject tokens
  signed with an unknown `kid`).

### I-06 Kill-switch activations spike

A sudden rise in `KILL` actions issued by the policy engine usually means either
a campaign detected (expected) or a misconfigured policy (not expected).

```bash
# Inspect recent policy changes
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  "https://$DOMAIN/api/v1/admin/audit?action=policy_update&limit=10" | jq .

# Freeze policy changes during investigation
curl -X POST -H "Authorization: Bearer $ADMIN_TOKEN" \
  "https://$DOMAIN/api/v1/admin/policy/freeze"
```

## Traffic failover to DR region

See `DR.md` Scenario 2. Operational steps only:

1. Confirm primary region is unrecoverable (not a transient network blip).
2. Page the DR captain (Director of Platform).
3. Execute the DNS cutover (`aws route53 change-resource-record-sets ...`).
4. TTL is 60 s; expect 2-3 min for full shift.
5. Watch `pmss_request_rate_total` in DR region — should ramp over ~5 min.

## Post-incident

Within 24h: file an incident report (template in `docs/incidents/TEMPLATE.md`).
Within 5 business days: blameless postmortem with action items.
