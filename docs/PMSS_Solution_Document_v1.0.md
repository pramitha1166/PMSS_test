# PayMedia Mobile Security Suite (PMSS)
## Solution Document v1.0

**Prepared for:** Sampath Bank PLC
**Prepared by:** Paymedia (Pvt) Ltd
**Date:** April 2026
**Classification:** Confidential

---

## 1. Executive Summary

PayMedia Mobile Security Suite (PMSS) is a runtime application self-protection (RASP) product for mobile banking apps. It ships in three pieces:

1. A **mobile SDK** embedded inside the bank's iOS and Android apps. It runs continuously while the app is open, watching for malware, tampering, and remote-control attacks against the customer's phone.
2. A **backend** the bank hosts on-prem. It receives threat events from devices, distributes signed security policy, and lets the bank push emergency controls to all installed apps without an app-store update.
3. An **admin console** the bank's security team uses to monitor threats, change policy, and trigger emergency actions.

PMSS does not collect customer personally identifiable information. All device identifiers are one-way SHA-256 hashes; the bank's own backend correlates those hashes to customer accounts.

This document describes what PMSS protects against, what each component does, the architecture, and the deployment model agreed for the Wishva Visa Accept integration.

---

## 2. Threats PMSS protects against

PMSS is purpose-built for the threat patterns Sri Lankan retail-banking apps face today. The list below is grouped by attacker capability.

### 2.1 Customer-device compromise

| Threat | What the attacker does | What PMSS does |
|---|---|---|
| **Rooted / jailbroken device** | Bypasses OS sandbox, reads other apps' data, sideloads modified banking apps | Detects rooting (Magisk, SuperSU, Cydia, etc.) via 30+ signals; native-code probe survives common evasion |
| **Repackaged / tampered app** | Repackages the bank's APK with credential-stealing code, redistributes via WhatsApp / fake stores | App-binary hash check (SHA-256 of DEX) reported to backend; signature mismatch triggers BLOCK or KILL action per policy |
| **Emulator / virtual device** | Runs the banking app inside an emulator to automate fraud at scale | Detects emulators (Android Emulator, BlueStacks, virtual machines) via 14+ signals |
| **Debugger attached** | Attaches a debugger to step through banking transactions, extract keys | Detects ptrace / lldb attachment in real time |

### 2.2 Runtime hooking and code injection

| Threat | What the attacker does | What PMSS does |
|---|---|---|
| **Frida / Xposed runtime hooking** | Injects code into the running app to bypass auth, read decrypted data, replay transactions | Native ARM64 detector scans loaded libraries, memory maps, and process state. Runs inside a `.so` so simple Java/Swift hooks cannot disable it |
| **MSHook / FishHook / Substrate (iOS)** | Replaces function pointers in a running app to bypass jailbreak detection or steal data | iOS native probe scans the dyld image list and bind opcodes; flags suspicious dylib injection |
| **Swizzling / reflection bypass** | Replaces the SDK's own detection methods with no-ops | Every detector result is HMAC-cross-checked between Java/Swift and the native module. Mismatch is itself a threat event (`CONFIG_TAMPERING`) |

### 2.3 Remote-access trojans (RATs) — the active scam vector in Sri Lanka

| Threat | What the attacker does | What PMSS does |
|---|---|---|
| **Gigabud, SpyNote, Cerberus, AhMyth and similar Android RATs** | Customer is socially engineered into installing a malicious app that abuses the Accessibility Service to read OTPs, type taps into the banking app, and exfiltrate data | Maintains a curated list of known RAT package names. Detects RATs installed on the device, including new variants pushed via OTA signature updates without an app release |
| **Accessibility Service abuse** | Any app abusing Accessibility to read/control other apps | Detects active Accessibility Services; policy can BLOCK transactions when a non-allowlisted Accessibility app is enabled |
| **Notification listener abuse** | Reads OTP SMS / push notifications | Detects active notification listeners not on the allowlist |
| **Remote-desktop apps** | TeamViewer / AnyDesk / RustDesk used to take over the customer's screen | Detects active remote-desktop / screen-sharing apps |
| **Tap injection / overlay attack** | Draws a malicious overlay on top of the banking app to capture clicks and input | Detects overlays drawn by other apps over the banking activity |

### 2.4 Network-layer attacks

| Threat | What the attacker does | What PMSS does |
|---|---|---|
| **Man-in-the-middle (MITM)** | Intercepts banking traffic via a malicious WiFi or proxy | TLS certificate pinning at SDK build time; SDK refuses to talk to any host whose cert chain doesn't match the embedded pin |
| **TLS downgrade** | Forces the connection to TLS 1.1 or unencrypted HTTP | SDK enforces TLS 1.3 minimum |
| **Cleartext traffic** | App misconfigured or modified to talk over HTTP | SDK refuses cleartext on production; emits a tamper event |
| **Cert pinning bypass via Frida** | Hooks the SDK's TLS verification | Pinning is enforced inside OkHttp (Android) / URLSession (iOS); native cross-check verifies pinning hasn't been bypassed |

### 2.5 Side-channel and privacy attacks

| Threat | What the attacker does | What PMSS does |
|---|---|---|
| **Screen recording / screenshot** | Records the customer entering credentials or seeing balances | App can mark sensitive screens with `FLAG_SECURE` (Android) / dim-when-backgrounded (iOS); SDK reports if active screen capture is detected |
| **Keylogger via custom keyboard** | Customer has installed a third-party keyboard that logs banking credentials | Detects active third-party / custom keyboards on sensitive input fields |
| **Clipboard scrapers** | Background apps reading clipboard for OTP / account numbers | Detects suspicious clipboard reads in foreground transitions |

---

## 3. The Mobile SDK — what it does

The PMSS SDK is a single artefact (Android AAR or iOS XCFramework) the bank's mobile team adds to their build. It runs as a background coroutine inside the app process and exposes a small public API.

### 3.1 What the SDK does at app launch

1. Loads its native library (`libpmss_core.so` on Android, static lib on iOS) — refuses to start if the library is missing or stripped.
2. Verifies the activation token (a JWT signed by the bank's PMSS backend) using the bank's public key embedded at SDK build time. Rejects forged or expired tokens.
3. Generates or loads a **device fingerprint hash** — a SHA-256 over device-stable identifiers and a salt. This hash is stable across app restarts but cannot be reversed to identify the device.
4. Fetches the current security policy from the backend, verifies the ECDSA signature on the policy, applies it.
5. If the bank has activated a kill switch, applies it now (downgrades all enforcement actions to silent reporting).
6. Starts the threat-detection loop.

### 3.2 What the SDK detects continuously

Each detector runs on its own schedule (root every 60s, Frida every 30s, RAT scan every 5 min, etc.). Every detection produces a **threat event** containing:
- Event ID (UUID)
- Timestamp
- Device hash, session hash
- Threat class (e.g. `root_detected`, `frida_detected`, `accessibility_rat`)
- Severity (info / low / medium / high / critical)
- Action taken (allow / report / warn / block / kill)
- HMAC-SHA256 signature

The event is signed locally with a hardware-backed key (Android Keystore / iOS Secure Enclave) and queued for delivery to the backend. If the backend is unreachable, events are buffered locally in encrypted storage and replayed when connectivity returns.

### 3.3 What the SDK does in response

The bank's policy (set in the admin console, signed by the bank's backend) decides what the SDK does for each detected threat. Five actions are available:

| Action | User-visible effect | Use case |
|---|---|---|
| **ALLOW** | Nothing | Whitelisted threats; events not even reported |
| **REPORT** | Nothing visible to the user | Telemetry-only — useful when policy is in tuning mode |
| **WARN** | Non-blocking dialog ("Security alert. We've detected ...") | Low-confidence threats; user can dismiss and continue |
| **BLOCK** | Full-screen block; user must close the app | Confirmed compromise; transaction not allowed |
| **KILL** | App terminates immediately via raw `exit_group` syscall | Critical threat (binary tampered, kernel exploit detected); restart of the app on a clean device required |

Policy is changeable from the admin console without an app release. SDK polls for new policy every 5 minutes.

### 3.4 What the SDK exposes to the bank's app code

```kotlin
// Android
val deviceHash = PMSS.getDeviceHash()
val appHash = PMSS.getAppHash()
val riskScore = PMSS.getSessionRiskScore()    // 0–100
val riskLevel = PMSS.getSessionRiskLevel()    // trusted / moderate / low / untrusted
PMSS.onThreat { event -> /* live stream of threats */ }
```

```swift
// iOS
let deviceHash = PMSS.shared.getDeviceHash()
let appHash = PMSS.shared.getAppHash()
let riskScore = PMSS.shared.getSessionRiskScore()
PMSS.shared.delegate = self  // didDetect callback
```

The bank's own app uses these to:
- Bind the device hash to the customer at first login (so the bank's fraud team can correlate threats to accounts).
- Step up authentication when risk score drops below a threshold (e.g. require biometric on a transfer if risk < 60).
- Refuse high-value transfers entirely if the device is in BLOCK state.
- Stream threats to the bank's own SIEM for correlation.

---

## 4. The Backend — what it does

The PMSS backend is a single Spring Boot 3 fat JAR (~92 MB) that runs on one VM (or one Tanzu pod). It serves four logical roles, all in one JVM.

### 4.1 Policy distribution

- Stores the security policy for each app (per threat-class action map, cooldowns, sensitivity levels).
- Signs every policy response with the bank's ECDSA P-256 private key.
- Serves policy to SDKs via `GET /api/v1/policy/{app_id}`. Every response carries an `X-PMSS-Signature` header the SDK verifies before applying.
- Embeds the kill switch (if active) inside the policy response.

### 4.2 Threat-event ingestion

- Accepts events from SDKs at `POST /api/v1/events`, validates HMAC signature, validates JWT bearer token + tenant binding (the JWT's `app_id` claim must match the event's app_id).
- Persists events to a Postgres `events_outbox` table.
- A scheduled poller batches events and dispatches them to handlers (analytics aggregation, real-time SIEM forwarding, audit log entries).
- Provides analytics endpoints (`GET /api/v1/analytics/...`) the admin console queries for dashboards.

### 4.3 Kill switch verification and distribution

- Accepts signed kill-switch payloads at `POST /api/v1/admin/kill-switch`. The payload is generated and signed offline on the bank's air-gapped HSM or smartcard quorum.
- Validates ECDSA signature, replay nonce, TTL (≤ 72 hours), `app_id` and `sdk_versions` scope.
- Stores the active kill switch in the database.
- Embeds it in subsequent policy responses; SDK applies on next 5-min poll.
- A new endpoint (added per the 21.04.2026 MOM) supports **device-level** kill switches — disable PMSS enforcement on a specific `device_hash` from the admin portal without affecting other devices.

### 4.4 OTA RAT signature distribution

- Stores the list of known malicious package names (currently 60+ RAT signatures including Gigabud, SpyNote, Cerberus, AhMyth).
- Bank's security team adds new signatures via the admin console as new dropper campaigns are identified.
- SDKs poll `GET /api/v1/signatures/{app_id}` and receive the updated list within 5 minutes — no app release required to roll out new RAT detection.

### 4.5 Activation-token issuance and JWKS

- Issues activation JWTs signed with RSA 2048 (RS256). Tokens encode the app_id, environment, entitled modules, scope, and config URL.
- Exposes `GET /.well-known/jwks.json` for SDK and any internal verifier to fetch the public key set.
- The signing key is generated on first boot of the backend, persisted to disk at `/var/lib/pmss/jwt-signing-key.pem` (mode 0600), and survives restarts.

---

## 5. The Admin Console — what the bank's security team sees

The admin console is a Next.js web app served on port 3001 (proxied behind Nginx for TLS). Access is gated by RBAC.

### 5.1 Roles

| Role | Can see | Can change |
|---|---|---|
| **SUPER_ADMIN** | Everything across all tenants | Everything; manages other users |
| **TENANT_ADMIN** | Their own org's apps, devices, policy, kill switch, audit log | Their own org's policy, kill switch, RAT signatures, app onboarding |
| **SEC_ANALYST** | All threat events, devices, audit log (read-only) | Nothing — investigation role |
| **VIEWER** | Aggregate dashboards only; PII-redacted device list (no device_hash exposure) | Nothing |

### 5.2 Pages

- **Dashboard** — real-time threat counts, top threat classes, device trust distribution, policy-action breakdown.
- **Devices** — list of devices with their threat history, risk scores, last-seen, expandable to per-device event detail. The bank's fraud team correlates a row's `device_hash` to the customer in their own backend.
- **Policy editor** — per-threat-class action mapping, sensitivity levels, allowlists, cooldown windows. Saves and signs the new policy; SDKs pick up within 5 minutes.
- **Kill switch** — upload a signed payload (generated offline), see active and historical activations, revoke an active kill switch.
- **RAT signatures** — add or remove malicious package signatures. Pushed OTA to all installed SDKs on next poll.
- **Organisations & apps** — onboard new apps, rotate activation tokens, manage environments (sandbox/staging/production).
- **Audit log** — append-only, hash-chained record of every admin action (policy update, kill switch activation, RAT signature change, user creation, role change). Each record's hash links to the previous one; tampering is detectable.
- **Users** — SUPER_ADMIN only. Create users, set roles, assign to tenants.

### 5.3 Authentication

- Bootstrap super-admin seeded at install time with a one-time password.
- After bootstrap, OIDC federation with the bank's IdP (Azure AD / Okta / Keycloak) — required claims: `email`, `role`, `org_id`.
- All admin actions logged to the audit log with actor email + IP.

---

## 6. Architecture

### 6.1 Deployment topology (Sampath UAT)

```
┌──────────────────────────────────────────────────────────────┐
│                 1× Linux VM (Tanzu pod)                      │
│                  2 vCPU, 8 GB RAM, 50 GB SSD                 │
│                                                              │
│   ┌────────────────────────┐   ┌──────────────────────────┐  │
│   │   pmss-backend.jar     │   │   admin-console (Next)   │  │
│   │   1 JVM, port 8080     │   │   port 3001              │  │
│   │   - policy distribution│   │                          │  │
│   │   - event ingestion    │   │   served behind Nginx    │  │
│   │   - kill switch        │   │                          │  │
│   │   - RAT signatures     │   │                          │  │
│   │   - admin/RBAC         │   │                          │  │
│   │   - audit log          │   │                          │  │
│   │   - JWKS               │   │                          │  │
│   └─────────┬──────────────┘   └─────────┬────────────────┘  │
│             │                            │                   │
│             └─── Nginx :443 (TLS) ───────┘                   │
└─────────────────────────┬───────────────────────────────────┘
                          │ JDBC (intranet)
            ┌─────────────▼─────────────┐
            │  PostgreSQL 16            │
            │  Bank's existing or       │
            │  dedicated instance       │
            └───────────────────────────┘

       ▲
       │ HTTPS 443 (public)
       │
   ┌───┴───────────────────────────┐
   │  Customers' phones            │
   │  Wishva Visa Accept app       │
   │  with PMSS SDK embedded       │
   └───────────────────────────────┘
```

### 6.2 Why this shape

- **One JAR, one process** — banks' ops teams have asked for a deployment that doesn't require Kubernetes expertise. PMSS runs equally well on a VM with `java -jar` + systemd, or in a Tanzu pod, with the same artefact.
- **Postgres only** — no Redis, no Kafka, no message broker. The backend uses Caffeine for in-process caching and a Postgres outbox table for event queuing. Banks that prefer Redis or Kafka can flip an environment variable.
- **No outbound internet from the VM** — all communication is initiated by the SDK (poll-based). Bank doesn't need to open egress firewall rules.
- **Ingress via the bank's existing API gateway** is supported — PMSS can sit behind Apigee, Kong, F5, or NSX Advanced LB on Tanzu.

### 6.3 What's optional (deployable later if needed)

| Component | When to add |
|---|---|
| **auth-server** | If the bank wants PMSS to handle FIDO2 / TOTP / Cronto / push authentication. Most banks have their own auth — skip. |
| **attestation-verifier** | If the bank wants Google Play Integrity / Apple App Attest verification on every login. Adds outbound calls to Google/Apple. |
| **ml-api** | Behavioural analytics for advanced fraud scoring. Out of scope for Phase 01. |
| **Redis** | Set `PMSS_CACHE_PROVIDER=redis` if the bank already runs Redis and wants shared cache across replicas. |
| **Kafka** | Set `PMSS_EVENTS_TRANSPORT=kafka` for >5M MAU deployments where Postgres outbox is insufficient. |

---

## 7. Security model

### 7.1 Three cryptographic keys

PMSS operates with three independent ECDSA / RSA keypairs. The bank holds the private halves; SDK builds embed only the public halves.

| Key | Purpose | Private location | Rotation |
|---|---|---|---|
| **K-AUTH** (RSA 2048) | Signs activation JWTs for SDK init | On the backend VM at `/var/lib/pmss/jwt-signing-key.pem` (mode 0600), backed up to bank's secrets vault | 12 months |
| **K-CONFIG** (ECDSA P-256) | Signs policy responses to SDKs | Same VM, `/var/lib/pmss/config-signing-key.pem` | 12 months |
| **K-KILL** (ECDSA P-256) | Signs kill-switch payloads | **Air-gapped HSM or 2-of-2 smartcard quorum** — NEVER on any server | Only on suspected compromise |

The full key ceremony procedure is in `docs/security/KEY_CEREMONY.md`. It covers generation steps (with `openssl` commands), per-tenant SDK embedding, rotation, compromise response, and 2-of-2 backup logistics for K-KILL.

### 7.2 Tamper-evident audit log

Every admin action (policy change, kill switch, user creation, role change, RAT signature add/remove) produces an audit record. Each record contains:
- Actor email and IP
- Timestamp
- Action type, resource, details
- `prev_hash` — SHA-256 of the previous record's `curr_hash`
- `curr_hash` — SHA-256 of this record's canonical-JSON serialisation

A `verifyChain()` admin endpoint walks the table and reports any break in the chain. This makes after-the-fact tampering of admin actions detectable to bank auditors.

### 7.3 Defence in depth — what stops a sophisticated attacker

| Attacker capability | What stops them |
|---|---|
| Reverse-engineers the APK | App-binary hash check; signing certificate pinning; native code inside `.so` is harder to read than Java |
| Hooks SDK methods with Frida | Native-code probe runs in C; Java-layer hooks cannot disable it. Native ↔ Java HMAC cross-check catches result forgery |
| Forges a kill-switch payload | Requires K-KILL private key — held offline on bank's HSM. SDK refuses any payload not signed by that exact key |
| MITMs the policy fetch | Cert pinning rejects the connection; even if bypassed, policy ECDSA signature would fail |
| Replays a captured kill-switch | Replay nonce store persisted to encrypted storage; monotonic `issuedAt` enforced; replay rejected |
| Force-stops the app to bypass BLOCK screen | Persistent `kill_requested` flag in encrypted storage; SDK re-applies on next launch |

### 7.4 Privacy posture

- **No PII** in any threat event. Device identifiers are SHA-256 hashes; usernames, account numbers, device serial numbers, IMEIs never leave the device.
- **Customer correlation** is the bank's responsibility. The bank's own backend stores the mapping `customer_id → device_hash`.
- Compliant with CBSL data-residency guidance: all data stays inside the bank's infrastructure.
- GDPR/CCPA compatible — events are deletable on request via a backend admin endpoint.

---

## 8. Deployment and lifecycle

### 8.1 First install (UAT, 6 working days)

| Day | Activity | Owner |
|---|---|---|
| 0 | Bank provisions VM + Postgres + FQDN + TLS cert + intermediate CA cert | Bank IT Systems |
| 1 (am) | Paymedia engineer SSHes in, runs `docker compose -f docker-compose.minimal.yml up -d`, verifies `/actuator/health` UP | Paymedia |
| 1 (pm) | Key ceremony — generate K-CONFIG and K-AUTH on the VM (auto-generated on first boot but documented for ops). Bank's security officer present. | Paymedia + Bank ISD |
| 2 (am) | Seed first super-admin user; verify admin console loads via the public FQDN | Paymedia |
| 2 (pm) – 5 | Integrate PMSS SDK into the Wishva Visa Accept Android + iOS branches | Paymedia + Bank mobile team |
| 6 | Sample malicious app provided; build handed to ISD for Cryptogen scoped pen test | Paymedia |

### 8.2 Routine operations

- **Policy change**: bank security team edits in admin console → backend signs new policy → SDKs pick up within 5 minutes.
- **New RAT signature**: bank adds via admin console → pushed OTA to all SDKs in the next poll cycle. No app release needed.
- **Kill switch activation**: bank's security officer signs payload offline (air-gapped laptop with K-KILL smartcards) → uploads JSON to admin console → SDKs apply on next poll. TTL ≤ 72 hours.
- **Backend upgrade**: `docker compose pull && docker compose up -d` — zero data migration on minor versions.
- **TLS cert rotation**: ordinary bank ops — rotate the cert on Nginx; pin lookup is OTA via signed policy, no SDK change required.

### 8.3 Disaster recovery

- Postgres: bank's existing backup procedure. RPO 15 minutes is more than sufficient; PMSS data is mostly transient telemetry.
- Signing keys (K-AUTH, K-CONFIG): backed up encrypted to the bank's secrets vault. Restoration = drop the PEM files in `/var/lib/pmss/` and restart.
- K-KILL private key: 2-of-2 smartcard quorum; if both safes are destroyed, the bank emits a new K-KILL keypair and triggers an SDK release — kill switches issued under the old key become unverifiable but enforcement continues normally.

---

## Document control

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-04-23 | Paymedia | Initial release for Sampath Bank UAT |

For questions, contact:
**Sasindu Pathiranage**
Paymedia (Pvt) Ltd
sasindu@paymedia.lk
