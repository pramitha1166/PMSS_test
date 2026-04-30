# PMSS Key Compromise Response Runbook

**Audience:** PMSS operator on-call, bank security incident-response lead.
**Use this when:** you have a suspected or confirmed compromise of
K-AUTH, K-CONFIG, or K-KILL.
**Related:** [KEY_CEREMONY.md](./KEY_CEREMONY.md) for key definitions,
rotation procedures, and per-key compromise-impact analysis.

This runbook is structured around the four canonical phases: **Detect,
Contain, Remediate, Notify.** Each phase includes the per-key actions
the operator must take, with the target time-to-action.

---

## 0. Triage

Before executing containment, answer these three questions and record
the answers in the incident ticket:

1. **Which key is suspected?** K-AUTH / K-CONFIG / K-KILL. It matters:
   the three have different containment and remediation paths.
2. **What is the evidence?** Fingerprint mismatch, SIEM alert on key
   file access, anomalous F16 audit entry, JWKS mismatch, external
   report, or something else.
3. **Confirmed or suspected?** Confirmed = cryptographic evidence (e.g.
   a forged token verifiable with the expected public key but with no
   matching server-side issuance record). Suspected = circumstantial
   (e.g. file ACL changed).

If in doubt, assume **confirmed** and proceed.

---

## 1. Detect

The following indicators should each page the on-call:

### Automated indicators

| Indicator | Key | Source |
|-----------|-----|--------|
| Startup-log K-CONFIG SHA-256 does not match the evidence register | K-CONFIG | Nightly fingerprint-audit job |
| `/.well-known/jwks.json` content does not match the PEM file on disk | K-AUTH | Nightly JWKS-audit job |
| Kotlin vs native `EXPECTED_PUBKEY_SHA256` mismatch at SDK runtime | K-KILL | SDK telemetry (`KillSwitchVerifier` ERROR log) |
| F16 audit log entry for `key.rotated` that the operator did not perform | any | SIEM alert on audit stream |
| SIEM alert on open/chmod/copy of `jwt-signing-key.pem` or `config-signing-key.pem` by any principal other than the service user | K-AUTH / K-CONFIG | Host IDS |
| Physical tamper-seal broken on the K-KILL HSM safe | K-KILL | Facilities |

### Reactive indicators

- A tenant reports that its SDK accepted a policy the operator did not
  issue, or that enforcement silently downgraded to `REPORT` without a
  kill-switch the operator sanctioned.
- External researcher or bug-bounty report of a forged activation token
  or signed config.
- A tenant app unexpectedly points at an unfamiliar `config_url`
  post-activation.

---

## 2. Contain

Goal: stop ongoing abuse within **one hour** of detection. Containment
is deliberately aggressive — reversal is acceptable, ongoing compromise
is not.

### K-AUTH contain

1. **Revoke the compromised `kid` from the JWKS.** Publish an updated
   JWKS that excludes the compromised key. Resource servers pick up the
   change within the 5-minute JWKS cache TTL. This invalidates forged
   tokens at the resource-server boundary, but **does not** protect
   SDKs that verify JWT offline against the embedded public key — those
   must wait for the emergency SDK release.
2. **Block new token issuance** on `console-api` by feature-flagging the
   `POST /api/v1/apps/{appId}/tokens` endpoint to 503. Legitimate
   integrators lose the ability to issue new activation tokens until
   remediation is complete; accept this trade-off.
3. **Short-circuit token validation** at resource servers by rejecting
   tokens with `iat < <cutoff>` where cutoff is just before the
   suspected compromise window. Deploy as a rolling restart with a new
   environment variable; no code change needed if this hook is already
   present (see `config-service` and `event-bus` JWT validators).

### K-CONFIG contain

1. **Disable signed-config delivery** via feature flag
   `pmss.config.signing.enabled=false` on `config-service`. The SDK's
   `ConfigSignatureVerifier` rejects unsigned or invalidly-signed
   payloads, so SDKs fall back to their **cached last-known-good
   policy**. No new policy propagates until K-CONFIG is remediated.
2. **Freeze all policy pushes.** Disable the console-api policy UI and
   any automated policy updaters. Communicate the freeze to the bank's
   policy operators.
3. If the attacker may have already signed a malicious policy: inspect
   the config-service outbound-response log for any response signed in
   the suspect window and identify affected tenants.

### K-KILL contain

1. **You cannot contain a kill-switch payload that has already been
   accepted by a device.** The SDK persists it in
   `EncryptedSharedPreferences` and honours it until the TTL (max
   72 hours) elapses or the app is uninstalled. Document this as the
   risk window.
2. **Prevent further injection** by taking any deployed "kill-switch
   distribution" endpoint offline (there is no server-side routine path
   for kill-switch payloads today; they are distributed out of band to
   selected SDK builds). Confirm no new payload can be served.
3. **Physically secure** the air-gapped environment: lock down the
   safe(s), revoke the compromised smartcard(s), suspend both
   custodians' access pending investigation.

### Cross-cutting

- Snapshot the affected host's file system, memory, and audit logs
  before any remediation step, for forensic analysis.
- Rotate any credential that a compromise might also have exposed (the
  service-user SSH keys, the backup-storage credentials, the CI
  secrets).

---

## 3. Remediate

Goal: restore a known-good signing identity and eliminate the attacker's
ability to produce valid signatures. Target window: **24 hours for
server-side keys**, **5 business days for SDK-embedded public keys**.

### Key rotation matrix

| Key | Server-side rotation | SDK embedded-key rotation | Blocked on |
|-----|---------------------|---------------------------|-----------|
| K-AUTH | Within 24 hours per [KEY_CEREMONY.md §K-AUTH rotation](./KEY_CEREMONY.md#k-auth-scheduled-12-month-rotation) | Within 5 business days (emergency SDK release) | Nothing; JWKS handles transition |
| K-CONFIG | After SDK rollout telemetry confirms ≥99% DAU on the new SDK | Within 5 business days | SDK release reach; can split by tenant if needed |
| K-KILL | N/A (no server-side key) | Within 5 business days | Air-gapped ceremony, smartcard quorum |

### SDK emergency release cadence

- **Day 0 (incident):** detect, contain, triage. Engage the release
  engineering team.
- **Day 0–1:** run the tenant build pipeline with rotated public keys
  substituted (see [TENANT_BUILD_PIPELINE.md](./TENANT_BUILD_PIPELINE.md)).
  Sanity-run the placeholder-residue check and the fingerprint
  verification.
- **Day 1–2:** push artefacts to tenants' private registries; tenants
  begin emergency integration. Prioritize tenants with the largest user
  base first.
- **Day 2–5:** track rollout telemetry. Target ≥99% DAU on the rotated
  SDK by end of day 5. For K-CONFIG, only after this point does the
  server-side K-CONFIG cutover execute.
- **Day 5 onwards:** residual tail of old SDK users is monitored. A
  forced SDK EOL date is published at day 30 unless the tenant requests
  a documented extension.

### Destroy compromised private key material

- For K-AUTH / K-CONFIG: the compromised PEM file is archived to an
  offline, encrypted forensic store for the investigation, then
  cryptographically destroyed (overwrite-and-wipe on the host disk) per
  the bank's key-destruction policy. Witness and log the destruction.
- For K-KILL: both copies of the compromised `kill-switch-private.pem`
  are destroyed in-safe by the two custodians, witnessed and
  attestation-signed.
- In all cases, the evidence register entry for the compromised key is
  updated with status `COMPROMISED, DESTROYED YYYY-MM-DD`.

---

## 4. Notify

### Internal

- **Immediately on confirmed compromise:** PMSS operations lead, bank
  CISO, bank incident-response lead, PMSS release engineering.
- **Within 4 hours:** platform-wide all-hands security notification
  including scope and expected customer impact.

### External (tenants)

- **Within the disclosure SLA agreed with the bank CISO** (see
  [KEY_CEREMONY.md §Open questions](./KEY_CEREMONY.md#open-questions-for-bank-ciso-review)
  — default 24 hours for confirmed compromise if the CISO has not
  specified otherwise), notify all tenants using the template below.

### Regulator

- If Sri Lankan or other applicable financial-services regulation
  requires incident notification, the bank's regulatory-affairs team
  leads this step; PMSS operator supports with technical detail.

### Customer communications template

> **Subject:** PMSS security advisory — mandatory SDK upgrade required
>
> A cryptographic signing key used by the PMSS platform (K-*)
> was *confirmed compromised* / *suspected compromised* at
> *YYYY-MM-DD HH:MM UTC*. The key's role is *<one-line from
> KEY_CEREMONY.md>*.
>
> **Action required by you:** upgrade to PMSS SDK version
> *<new_version>*, available now in your private artefact registry, by
> *<deadline, typically day 5>*. Instructions for integration are
> unchanged from the standard upgrade path.
>
> **What we have done:**
> - Contained the compromise at *<timestamp>*; no further abuse is
>   possible at the server boundary.
> - Rotated the affected key; new keypair fingerprint SHA-256:
>   *<hex>*. Your replacement SDK embeds the new public key.
> - Preserved forensic evidence and engaged [internal / external]
>   investigators.
>
> **Potential impact on your users during the remediation window:**
> *<one-paragraph, key-specific>*. For K-KILL: up to 72-hour windows of
> monitoring-only (REPORT) enforcement on devices that accepted a
> forged payload before containment.
>
> **Questions:** escalate to *<operator contact>* with incident
> reference *INC-YYYY-NNNN*.

---

## Post-incident

Within 10 business days of the incident closing:

1. **Root-cause analysis** signed by the PMSS operations lead and the
   bank CISO. Include the attacker's entry point, the detection gap (if
   any), and the corrective actions.
2. **Evidence register update** with the new keypair fingerprint and
   the destruction record for the old private key.
3. **Runbook update** (this document) if any step proved insufficient
   or ambiguous during the response.
4. **Drill scheduling:** the next scheduled rotation drill for the
   affected key is moved forward so that the replacement key is
   rehearsed within 90 days.
