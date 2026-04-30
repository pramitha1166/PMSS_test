# PMSS Cryptographic Key Ceremony

**Status:** Production. Requires bank CISO sign-off before initial ceremony.
**Owners:** PMSS operator (primary), bank security team (reviewer and
K-KILL smartcard holders).
**Related:** [JWT_KEY_MGMT.md](../../backend/docs/JWT_KEY_MGMT.md) for
the operational JWKS plumbing of K-AUTH; this document does not repeat it.

---

## Overview

PMSS has three long-lived asymmetric signing keys. Each one anchors a
different trust relationship between the backend, the SDK embedded in
bank applications, and the off-line operator.

| Key | Purpose | Algorithm | Private key location | Public key embedding | Rotation cadence | Compromise impact |
|-----|---------|-----------|----------------------|----------------------|------------------|-------------------|
| **K-AUTH** | Sign SDK activation JWTs (RS256) | RSA 2048 | `/var/lib/pmss/jwt-signing-key.pem` on console-api host, mode 0600 | `/.well-known/jwks.json` at runtime **and** `PMSSConfig.EMBEDDED_AUTH_PUBLIC_KEY_BASE64` at build time | 12 months or on compromise | Attacker mints forged activation tokens; SDK init trusts attacker's `config_url`; MITM of policy until SDK re-release |
| **K-CONFIG** | Sign policy and other config-service responses (ECDSA-SHA256) | ECDSA P-256 | `/var/lib/pmss/config-signing-key.pem` on config-service host, mode 0600 | `ConfigSignatureVerifier.EMBEDDED_PUBLIC_KEY_BASE64` (Base64-DER) at SDK build time | 12 months or on compromise — requires SDK re-release | Attacker signs rogue policy payloads the SDK will accept (e.g. turn off enforcement); irreversible without SDK release |
| **K-KILL** | Sign emergency kill-switch payloads (ECDSA-SHA256) | ECDSA P-256 | AIR-GAPPED HSM or offline laptop under two-person control; **never** on any server | `KillSwitchVerifier.EMBEDDED_PUBLIC_KEY_BASE64` (Base64-DER) **and** `pmss_ks_verify.c` `EXPECTED_PUBKEY_SHA256` (raw SHA-256 bytes) at SDK build time; Kotlin and native cross-check at runtime | Rarely — only on compromise | Attacker mints a "disable enforcement" payload with up to 72h TTL for any app; emergency remediation requires app update |

All three keys are bound to a specific tenant at SDK build time. A
different tenant running a different bank app MUST use a different
keypair for each of the three roles. The per-tenant substitution
pipeline is documented in [TENANT_BUILD_PIPELINE.md](./TENANT_BUILD_PIPELINE.md).

---

## Key 1 — K-AUTH (JWT signing)

- **Purpose:** sign activation JWTs issued by `console-api` to SDK integrators. Every SDK init exchanges an activation JWT for its policy URL; the JWT is the anchor of initial trust.
- **Algorithm:** RSA 2048 (RS256).
- **Token validity:** 365 days (configurable via `pmss.console.token.validity-days`).
- **Private key:** PEM at `/var/lib/pmss/jwt-signing-key.pem` (overridable by `pmss.jwt.signing-key-path`) on the `console-api` host, mode `0600`, owned by the service user. Backed up to a sealed backup volume (encrypted-at-rest, separate storage domain).
- **Public key:**
  - Exposed at `/.well-known/jwks.json` for downstream resource servers (`config-service`, `event-bus`) to validate tokens dynamically.
  - Additionally embedded in the SDK at build time as `PMSSConfig.EMBEDDED_AUTH_PUBLIC_KEY_BASE64` so the SDK can verify the JWT **offline** during init before hitting the config URL.
- **Rotation:** every 12 months scheduled, or immediately on compromise.
- **Compromise impact:** attacker can mint forged activation tokens that bind an SDK instance to an attacker-controlled `config_url`. Result: full MITM of policy distribution until the next SDK release embeds the rotated public key. **Irreversible at the server** — the SDK copy trusts the embedded key, so resource-server-side JWKS rotation alone is not sufficient.

Detailed operational procedures for JWKS publication and resource-server
configuration live in
[backend/docs/JWT_KEY_MGMT.md](../../backend/docs/JWT_KEY_MGMT.md) —
do not duplicate them here.

---

## Key 2 — K-CONFIG (policy signing)

- **Purpose:** sign the outbound body of `config-service` responses (policy JSON, module config, remote feature flags). The SDK refuses to apply any config that does not verify against the embedded public key. This replaced an earlier symmetric-HMAC scheme that the backend could not share and that left production SDKs either rejecting all signed configs or silently skipping verification.
- **Algorithm:** ECDSA P-256 with SHA-256 (JCA `SHA256withECDSA`). Signatures are transported as Base64-encoded DER in an HTTP header.
- **Private key:** `/var/lib/pmss/config-signing-key.pem` (overridable by `pmss.config-signing.key-path`), mode `0600`, owned by the service user.
- **Public key:**
  - `.pub.pem` sibling file is written alongside the private key on first generation. If the private key is present but the public PEM is missing, `config-service` refuses to start. This is deliberate: silently regenerating would invalidate every deployed SDK.
  - DER-encoded, Base64-wrapped, and baked into the SDK at build time as `ConfigSignatureVerifier.EMBEDDED_PUBLIC_KEY_BASE64` via `X509EncodedKeySpec`.
- **Rotation:** every 12 months scheduled, or immediately on compromise. **Requires SDK re-release** because the embedded public key is static in the compiled artefact.
- **Compromise impact:** attacker can sign arbitrary policy payloads that deployed SDKs will accept as authentic — including policy that downgrades every module to `REPORT`, or redirects event submission. Recovery requires rotating the key and pushing a new SDK release to every tenant app.

On startup, `config-service` logs the SHA-256 fingerprint of the loaded
public key so operators can cross-check that the key baked into a
released SDK matches what the backend actually uses. The nightly audit
check (see [Audit and evidence](#audit-and-evidence)) compares this
fingerprint to the recorded value.

---

## Key 3 — K-KILL (kill-switch signing)

- **Purpose:** sign the emergency "disable enforcement" kill-switch payload. When a critical false-positive is causing customer outage, the operator issues a signed payload that the SDK accepts for up to **72 hours**, during which enforcement actions (`BLOCK`, `KILL`, `WARN`) are downgraded to `REPORT`. The payload is replay-protected by nonce, monotonic `issuedAt`, and per-app binding.
- **Algorithm:** ECDSA P-256 with SHA-256, verified inside `libpmss_core.so` via mbedTLS to defeat Frida hooks on JCA's `Signature.verify`.
- **Private key:** **AIR-GAPPED.** Held on an offline HSM or dedicated offline laptop. **Never** touches any server, CI pipeline, or cloud storage. Access control: two smartcards, both required to unlock, held by separate custodians from the bank security team (quorum = 2).
- **Public key:** baked into the SDK in **two** places, which the SDK cross-checks at runtime:
  1. `KillSwitchVerifier.EMBEDDED_PUBLIC_KEY_BASE64` — Base64-DER, used by the Kotlin-side pre-check.
  2. `pmss_ks_verify.c` `EXPECTED_PUBKEY_SHA256` — raw SHA-256 of the DER, bound inside `libpmss_core.so` and returned via `PMSSNative.expectedPubkeySha256()`.

  If the Kotlin-computed SHA-256 of `EMBEDDED_PUBLIC_KEY_BASE64` does not match the native `EXPECTED_PUBKEY_SHA256`, the SDK refuses to verify any kill-switch payload and logs ERROR. This defeats a tamper that modifies only one side.
- **Rotation:** **rarely** — only on suspected compromise of the HSM or smartcards. Each rotation forces a full SDK re-release to every tenant.
- **Compromise impact:** attacker can mint a "disable enforcement" kill-switch payload for any targeted `app_id`, valid up to 72 hours. During that window, the SDK behaves as monitoring-only. Emergency revocation requires pushing an app update with a new embedded public key — there is no server-side revocation channel for a kill-switch payload that has already been accepted and persisted in `EncryptedSharedPreferences`.

---

## Generation procedure

All three generation procedures use OpenSSL 3.x. Record the SHA-256
fingerprint of each generated public key at the time of ceremony and
enter it into the bank's evidence register before the key is used.

### K-AUTH

```shell
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out jwt-signing-key.pem
chmod 600 jwt-signing-key.pem
openssl rsa -in jwt-signing-key.pem -pubout -out jwt-signing-key.pub.pem
openssl rsa -in jwt-signing-key.pem -pubout -outform DER \
  | openssl dgst -sha256
```

Note: `console-api` auto-generates this key on first boot if absent. For
production, prefer manual generation so the fingerprint is recorded
**before** the first activation token is issued. Move both PEM files
into `/var/lib/pmss/` with the service user as owner and mode `0600`.

### K-CONFIG

```shell
openssl ecparam -name prime256v1 -genkey -noout -out config-signing-key.pem
chmod 600 config-signing-key.pem
openssl ec -in config-signing-key.pem -pubout -out config-signing-key.pub.pem
openssl ec -in config-signing-key.pem -pubout -outform DER \
  | base64 > config-signing-key.pub.der.b64
openssl ec -in config-signing-key.pem -pubout -outform DER \
  | openssl dgst -sha256
```

Record the SHA-256 fingerprint. The contents of
`config-signing-key.pub.der.b64` are what the tenant build pipeline
substitutes into the SDK source. Both `.pem` and `.pub.pem` must be
deployed together to the config-service host; `config-service` refuses
to boot if the private key is present and the public PEM is missing.

### K-KILL (AIR-GAPPED)

**Perform only on an offline machine with no network interface.** Use a
freshly-imaged laptop or an HSM-bound workflow. Both smartcard
custodians must be physically present.

```shell
openssl ecparam -name prime256v1 -genkey -noout -out kill-switch-private.pem
openssl ec -in kill-switch-private.pem -pubout -outform DER \
  | base64 > kill-switch-public.der.b64
openssl ec -in kill-switch-private.pem -pubout -outform DER \
  | openssl dgst -sha256 -binary \
  | xxd -i > kill-switch-pubkey-sha256.h
openssl ec -in kill-switch-private.pem -pubout -outform DER \
  | openssl dgst -sha256
```

Record the SHA-256 fingerprint in the evidence register, witnessed by
both smartcard custodians.

Transfer **only** the following artefacts to the build machine, on a
read-only USB stick whose serial and checksum are logged:

- `kill-switch-public.der.b64`
- `kill-switch-pubkey-sha256.h`

`kill-switch-private.pem` **never** leaves the air-gapped environment.
Store **two** copies in two physically separate safes at two separate
sites, each protected by a smartcard from a different custodian.
Restoration requires presence of both custodians (quorum = 2).

---

## Per-tenant substitution in the SDK build pipeline

The SDK source ships with placeholder constants that the CI must
replace per tenant. Full detail is in
[TENANT_BUILD_PIPELINE.md](./TENANT_BUILD_PIPELINE.md). Summary
pseudo-code:

```shell
# CI inputs (from the tenant key ceremony, signed and retrieved from
# the secure tenant vault):
#   tenant_config_pubkey.der.b64
#   tenant_auth_pubkey.der.b64
#   tenant_killswitch_pubkey.der.b64
#   tenant_killswitch_pubkey_sha256.hex

sed -i "s|REPLACE_WITH_ACTUAL_CONFIG_PUBLIC_KEY|$(cat tenant_config_pubkey.der.b64)|" \
    android/core/src/main/java/lk/paymedia/pmss/core/config/ConfigSignatureVerifier.kt
sed -i "s|REPLACE_WITH_ACTUAL_AUTH_PUBLIC_KEY|$(cat tenant_auth_pubkey.der.b64)|" \
    android/core/src/main/java/lk/paymedia/pmss/core/PMSSConfig.kt
sed -i "s|REPLACE_WITH_ACTUAL_PUBLIC_KEY|$(cat tenant_killswitch_pubkey.der.b64)|" \
    android/core/src/main/java/lk/paymedia/pmss/core/killswitch/KillSwitchVerifier.kt

# Native C constant (SHA-256 of the DER pubkey, not the key itself):
python3 scripts/substitute_native_hash.py \
    --in android/core/src/main/cpp/pmss_ks_verify.c \
    --hash "$(cat tenant_killswitch_pubkey_sha256.hex)"

./gradlew :core:assembleRelease
```

**Log-and-fail:** after substitution, the pipeline greps every output
artefact for the strings `REPLACE_WITH_ACTUAL`, `EXPECTED_PUBKEY_SHA256
placeholder`, and the placeholder hex `00000000...`. Any hit fails the
build hard.

---

## Rotation procedure (per key)

### K-AUTH (scheduled 12-month rotation)

1. Generate the new key per [Generation procedure — K-AUTH](#k-auth).
2. Bump `pmss.jwt.key-id` (e.g. `pmss-signing-key-v2`).
3. Deploy the new PEM to all `console-api` replicas' shared storage.
4. Rolling-restart `console-api`. Both the old `kid` (served from previous deployments if any) and the new `kid` can coexist in the JWKS for a grace period; resource servers pick up the JWKS refresh within 5 minutes.
5. New activation tokens are minted with the new key; tokens already issued remain valid until their `exp`.
6. Cut the next tenant SDK release with the updated `PMSSConfig.EMBEDDED_AUTH_PUBLIC_KEY_BASE64`. Until a given tenant upgrades its embedded SDK, that tenant still trusts the previous public key — keep the previous key in the JWKS until every tenant has migrated, or until the forced SDK EOL date, whichever is sooner.
7. Audit-log the rotation as a `SUPER_ADMIN` F16 event: `key.rotated` with details `{ "key": "K-AUTH", "old_kid": "...", "new_kid": "...", "new_fingerprint_sha256": "..." }`.

### K-CONFIG (scheduled 12-month rotation)

1. Generate the new key per [Generation procedure — K-CONFIG](#k-config). Record the new public key SHA-256 fingerprint.
2. Ship a tenant SDK release whose `ConfigSignatureVerifier.EMBEDDED_PUBLIC_KEY_BASE64` is the **new** public key.
3. Wait until all tenant apps have rolled out the new SDK. This step is the critical path — cutover cannot proceed until install telemetry shows the old SDK below an agreed threshold (default: < 1% of DAU).
4. Replace `/var/lib/pmss/config-signing-key.pem` with the new private key **and** `.pub.pem`. Restart `config-service`.
5. Verify that `config-service` startup log shows the new SHA-256 fingerprint matching the ceremony record.
6. Audit-log as F16 `SUPER_ADMIN` event `key.rotated` with `{ "key": "K-CONFIG", "new_fingerprint_sha256": "..." }`.

If the tenant base cannot migrate in time, stage rotation per-tenant by
deploying separate `config-service` instances with per-tenant keys.

### K-KILL (on-compromise rotation only)

1. Convene both smartcard custodians at the air-gapped site.
2. Generate the new key per [Generation procedure — K-KILL](#k-kill-air-gapped).
3. Transfer `kill-switch-public.der.b64` and `kill-switch-pubkey-sha256.h` to the build system via a new read-only USB. Destroy or quarantine the previous USB.
4. Cut an emergency SDK release of every tenant embedding the new public key **and** the new native SHA-256. Version-bump major or minor so the release is unambiguous.
5. Push the new SDK through each tenant's release channel on the "emergency" SLA (see [COMPROMISE_RESPONSE.md](./COMPROMISE_RESPONSE.md)).
6. Destroy or securely archive the previous `kill-switch-private.pem` per the bank's key-destruction policy. Witness and log the destruction.
7. Audit-log as F16 `SUPER_ADMIN` event `key.rotated` with `{ "key": "K-KILL", "new_fingerprint_sha256": "...", "reason": "compromise|drill|scheduled" }`.

---

## Compromise response (per key)

A compromise is **suspected** if any of the following is observed:
- Fingerprint mismatch between the startup log and the evidence register.
- Unexpected signatures verified at the SDK that the backend has no record of issuing.
- Unexpected JWKS content on `/.well-known/jwks.json`.
- Unexplained audit events on the key file (open / chmod / copy).
- Physical breach of the air-gapped K-KILL storage.

See [COMPROMISE_RESPONSE.md](./COMPROMISE_RESPONSE.md) for the full
runbook. High-level per-key summary:

### K-AUTH compromise

- **Within 1 hour:** revoke the old `kid` from the JWKS (publish an empty JWKS or a JWKS containing only a freshly-rotated key). Invalidate all outstanding activation tokens on the resource servers by short-circuiting token validation on `iat < now()`.
- **Within 24 hours:** rotate K-AUTH per the rotation procedure. Force-issue new activation tokens to all legitimate tenants out of band.
- **Emergency SDK release:** within 5 business days, embed the new public key into every tenant SDK.
- **Customer comms:** notify all tenants within the bank's disclosure SLA (see [Open questions](#open-questions-for-bank-ciso-review)).

### K-CONFIG compromise

- **Within 1 hour:** disable signed-config delivery by feature flag (SDK falls back to its cached last-known-good policy; no new policy is applied until signing is re-established). Halt all policy pushes.
- **Within 24 hours:** generate a new K-CONFIG per the rotation procedure, but **do not** cut over the server until the SDK release is in hand.
- **Emergency SDK release:** within 5 business days, embed the new public key. Cut the server over only after rollout telemetry confirms reach.
- **Customer comms:** notify all tenants.

### K-KILL compromise

- **Within 1 hour:** prepare an emergency SDK release. There is no server-side kill for a kill-switch payload that has already been accepted by a device (it is sealed in `EncryptedSharedPreferences` until expiry, max 72 hours).
- **Within 24 hours:** generate a new K-KILL per the air-gapped procedure. Issue an emergency SDK release embedding the new public key and the new native SHA-256.
- **Customer comms:** notify all tenants of potential up-to-72-hour monitoring-only windows on affected devices.

---

## Key backup and disaster recovery

- **K-AUTH and K-CONFIG:** encrypted backup on storage separate from the
  production hosts, in a distinct failure domain. Encrypted at rest with
  AES-256-GCM under a backup KEK held by the bank security team.
  Recovery rehearsal at least annually, recorded as an audit event.
- **K-KILL:** two physical smartcards held in two separate safes at two
  separate sites. Quorum = 2. Recovery rehearsal at least annually,
  witnessed by both custodians, recorded as a signed attestation.
- Backup media MUST be labelled with the generation-ceremony fingerprint
  and date; restoration MUST verify the fingerprint before the key is
  put back into service.

---

## Audit and evidence

- Each key's SHA-256 fingerprint is recorded at generation time in the
  bank's evidence register, signed by at least two witnesses.
- `config-service` logs the K-CONFIG public key SHA-256 at startup; this
  is collected by the platform's log pipeline and compared automatically
  nightly to the register entry. Mismatch pages the on-call.
- The published JWKS fingerprint is similarly compared nightly to the
  PEM file fingerprint on disk.
- Any key rotation MUST be logged in the F16 audit log as a
  `SUPER_ADMIN` event with `action = "key.rotated"`, including the old
  and new fingerprints. The audit log is hash-chained and tamper-evident.
- Key-file access events (open, chmod, copy) on the host file system MUST
  be forwarded to the SIEM and alerted.

---

## Open questions for bank CISO review

These are explicit decisions required from the bank CISO before the
first production ceremony. They are **not** defaulted in this document.

1. **HSM vendor preference for K-KILL.** Do you require a FIPS 140-3
   Level 3 HSM (e.g. Thales, Entrust nShield, YubiHSM 2) or is an
   offline-laptop-with-encrypted-disk workflow acceptable for year one?
2. **K-KILL smartcard custodians.** Who are the two named smartcard
   custodians? What is the succession procedure on personnel change
   (smartcard re-provisioning is a ceremony, not a handover)?
3. **Rotation drill frequency.** Is annual rotation-and-recovery drilling
   sufficient, or do you require semi-annual? Who witnesses the drill?
4. **Regulatory residency.** Must K-AUTH / K-CONFIG private keys, their
   backups, and the K-KILL HSM all physically reside inside Sri Lanka?
   What cross-border movement is permitted, if any?
5. **Incident disclosure SLA.** On suspected compromise of any of the
   three keys, what is the maximum permissible delay before the bank's
   customer base is formally notified — 24 hours, 72 hours, or regulator-
   specified? What template and channel?
6. **K-KILL usage authorization.** Who may authorize signing a K-KILL
   payload? (The signing operation itself requires quorum = 2 for
   smartcards; the decision to sign should have a documented approver,
   e.g. the CISO or a named delegate.)
7. **Fingerprint-register storage.** Where is the evidence register
   kept, in what format, and who is authorized to add entries? Is it
   itself backed up to a separate failure domain?
