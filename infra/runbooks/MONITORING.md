# PMSS — Monitoring & Alerting

Every PMSS service exposes Prometheus metrics on `/actuator/prometheus`. The Helm
chart ships `ServiceMonitor` resources that the Prometheus Operator auto-discovers.

## Minimum deployment

```bash
# Prometheus Operator + Grafana
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm install kube-prometheus prometheus-community/kube-prometheus-stack \
  -n monitoring --create-namespace \
  --set grafana.adminPassword="$(openssl rand -base64 24)"
```

After install, `ServiceMonitor` objects in the `monitoring` namespace (created by
this chart) are picked up automatically.

## Key metrics

| Metric | Type | What it tells you | Threshold |
|---|---|---|---|
| `pmss_jwt_issuance_total` | counter | Token issuance rate. Should match login volume. | Alert if drops > 80% vs 1h baseline for 5 min. |
| `pmss_policy_fetch_duration_seconds` | histogram | Policy fetch latency SDK experiences. | Alert if p99 > 500 ms for 10 min. |
| `pmss_event_ingest_rate_total` | counter | Event volume arriving from SDKs. | Alert if drops > 90% vs 1h (sensor outage). |
| `pmss_event_ingest_rejected_total` | counter | HMAC or schema validation failures. | Alert if > 1% of ingested for 5 min. |
| `pmss_killswitch_activations_total` | counter | `KILL` actions issued. | Alert on any rate > 10/min (campaign in progress). |
| `pmss_audit_chain_verify_lag_seconds` | gauge | Age of last successful audit-chain verify. | Alert if > 1 hour. |
| `pmss_config_signature_failures_total` | counter | SDKs rejecting bad policy signatures. | Alert on ANY non-zero (possible MITM or key mismatch). |
| `pmss_rat_signature_publish_total` | counter | New threat-signature rollouts. | Informational — chart on dashboard. |
| JVM: `jvm_memory_used_bytes`, `jvm_gc_pause_seconds_sum` | gauge/counter | Health of JVM. | Standard JVM alerts (heap > 85%, long GC). |

## Sample PrometheusRule

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata: { name: pmss-alerts, namespace: monitoring }
spec:
  groups:
    - name: pmss.critical
      rules:
        - alert: PMSSJWTIssuanceDrop
          expr: |
            (sum(rate(pmss_jwt_issuance_total[5m])) /
             sum(rate(pmss_jwt_issuance_total[1h] offset 1h))) < 0.2
          for: 5m
          labels: { severity: critical }
          annotations: { summary: "JWT issuance down >80% vs baseline" }
        - alert: PMSSConfigSignatureFailures
          expr: increase(pmss_config_signature_failures_total[5m]) > 0
          for: 1m
          labels: { severity: critical }
          annotations: { summary: "SDKs rejecting config signatures" }
        - alert: PMSSAuditChainStale
          expr: pmss_audit_chain_verify_lag_seconds > 3600
          for: 10m
          labels: { severity: high }
        - alert: PMSSPolicyFetchP99Slow
          expr: histogram_quantile(0.99, sum(rate(pmss_policy_fetch_duration_seconds_bucket[5m])) by (le)) > 0.5
          for: 10m
          labels: { severity: high }
```

## Dashboards

Grafana dashboards live in `infra/monitoring/grafana/dashboards/`:

- `pmss-overview.json` — fleet-wide traffic, latency, error rates.
- `pmss-security.json` — kill-switch rate, blocked actions, attestation failures.
- `pmss-infrastructure.json` — Postgres / Redis / Kafka health.
- `pmss-sdk-health.json` — per-app device count, SDK version spread, signature-miss rate.

Import by pointing the Grafana datasource at Prometheus and using the provisioning
ConfigMap shipped in `infra/monitoring/grafana/datasources.yml`.

## Log aggregation

Not included in this chart. Recommended stack:

- Loki + Promtail (lightweight, integrates with Grafana), OR
- Fluent Bit → Elasticsearch / OpenSearch, OR
- Bank's existing SIEM (Splunk, QRadar) via syslog sidecar.

All PMSS services log JSON on stdout. Key fields: `timestamp`, `level`,
`logger`, `traceId`, `spanId`, `requestId`, `appId`, `tenantId`.
