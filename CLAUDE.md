# PMSS - PayMedia Mobile Security Suite

## Project Conventions

This document defines the canonical conventions for the PMSS monorepo.
All contributors and agents MUST follow these rules.

---

## 1. Repository Structure

```
PMSS/
  android/          # Android SDK modules (Kotlin 2.x)
  ios/              # iOS SDK modules (Swift 6)
  backend/          # Backend services (Java 21, Spring Boot)
  ml/               # ML pipeline (Python 3.12+, pytest)
  shared/           # Cross-platform schemas, contracts, docs
    schemas/        # JSON Schema definitions (source of truth)
  infra/            # Terraform / Helm / CI configs
  .github/          # GitHub Actions workflows
```

---

## 2. Package & Module Naming

### Android (Kotlin 2.x)
- Root package: `lk.paymedia.pmss`
- Module packages follow: `lk.paymedia.pmss.<module>`
  - `lk.paymedia.pmss.appshield`
  - `lk.paymedia.pmss.overlayshield`
  - `lk.paymedia.pmss.ratshield`
  - `lk.paymedia.pmss.deviceshield`
  - `lk.paymedia.pmss.cryptoshield`
  - `lk.paymedia.pmss.authshield`
  - `lk.paymedia.pmss.biometricshield`
  - `lk.paymedia.pmss.core` (shared types, ThreatEvent, PolicyEngine)
- Gradle module IDs: `:pmss-core`, `:pmss-appshield`, `:pmss-overlayshield`, etc.
- Published artifact group: `lk.paymedia.pmss`

### iOS (Swift 6)
- SPM package name: `PMSS`
- Module targets:
  - `PMSSCore`
  - `PMSSAppShield`
  - `PMSSOverlayShield`
  - `PMSSRATShield`
  - `PMSSDeviceShield`
  - `PMSSCryptoShield`
  - `PMSSAuthShield`
  - `PMSSBiometricShield`
- Bundle identifiers: `lk.paymedia.pmss.<module>`

### Backend (Java 21)
- Root package: `lk.paymedia.pmss.backend`
- Service packages: `lk.paymedia.pmss.backend.<service>`
  - `lk.paymedia.pmss.backend.ingest`
  - `lk.paymedia.pmss.backend.policy`
  - `lk.paymedia.pmss.backend.dashboard`
  - `lk.paymedia.pmss.backend.ml`

### ML Pipeline (Python 3.12+)
- Package: `pmss_ml`
- Sub-packages: `pmss_ml.behavioural`, `pmss_ml.rat_classifier`, `pmss_ml.feature_engineering`

---

## 3. Canonical Data Model: ThreatEvent

Every module emits a `ThreatEvent` with the following canonical fields.
The source-of-truth schema lives at `shared/schemas/security-event.schema.json`.

| Field            | Type       | Required | Description                                       |
|------------------|------------|----------|---------------------------------------------------|
| `event_id`       | string     | yes      | UUID v4, generated client-side                    |
| `timestamp`      | string     | yes      | ISO-8601 UTC (e.g. `2025-06-15T08:30:00.000Z`)   |
| `schema_version` | integer    | yes      | Currently `2`                                     |
| `app_id`         | string     | yes      | Integrator's application identifier               |
| `device_hash`    | string     | yes      | `SHA-256(deviceFingerprint + salt)`                |
| `session_hash`   | string     | yes      | `SHA-256(sessionToken)`                           |
| `module`         | enum       | yes      | One of the 7 shield module identifiers            |
| `threat_class`   | string     | yes      | Canonical threat class (see `threat-classes.json`)|
| `severity`       | enum       | yes      | `info | low | medium | high | critical`          |
| `action_taken`   | enum       | yes      | Policy action applied (see section 4)             |
| `os_platform`    | enum       | yes      | `android | ios`                                   |
| `os_version`     | string     | yes      | OS version string                                 |
| `sdk_version`    | string     | yes      | PMSS SDK version (SemVer)                         |
| `offender_pkg`   | string     | no       | Package name of offending app (if applicable)     |
| `risk_score`     | integer    | yes      | Composite risk score 0-100                        |
| `hmac_sha256`    | string     | yes      | HMAC-SHA256 signature over event payload          |

---

## 4. Policy Actions

All policy decisions resolve to one of these five actions, in ascending severity:

| Action   | Code | Behaviour                                                        |
|----------|------|------------------------------------------------------------------|
| `ALLOW`  | 0    | Permit operation; no user-visible effect                         |
| `REPORT` | 1    | Permit operation; send event to backend silently                 |
| `WARN`   | 2    | Show non-blocking warning to user; send event                   |
| `BLOCK`  | 3    | Block the specific operation; send event                         |
| `KILL`   | 4    | Terminate the application immediately; send event                |

Policy configuration is defined in `shared/schemas/policy-config.schema.json`.
Policies are fetched from the backend on SDK init and cached locally with a TTL.

---

## 5. Backend API Conventions

- Protocol: REST over HTTPS (TLS 1.3 minimum)
- Payload format: JSON (UTF-8)
- API specification: OpenAPI 3.0 (specs live in `backend/openapi/`)
- Base path: `/api/v1/`
- Authentication: mTLS for SDK-to-backend; OAuth 2.0 + JWT for dashboard
- Endpoints follow resource naming:
  - `POST /api/v1/events` - Ingest security events (batch supported)
  - `GET  /api/v1/policies/{app_id}` - Fetch active policy config
  - `PUT  /api/v1/policies/{app_id}` - Update policy config
  - `GET  /api/v1/devices/{device_hash}/score` - Get device trust score
  - `GET  /api/v1/analytics/threats` - Query threat analytics
- Error responses follow RFC 7807 (Problem Details for HTTP APIs)
- Rate limiting: Token bucket per `app_id`, headers `X-RateLimit-*`
- Request IDs: Every request gets `X-Request-Id` header (UUID v4)
- Pagination: Cursor-based with `cursor` and `limit` query params

---

## 6. Testing Requirements

### Android (Kotlin 2.x)
- Framework: JUnit 5 + Mockito-Kotlin
- Coverage target: 80% line coverage minimum per module
- Instrumented tests: AndroidX Test + Espresso for UI-dependent checks
- Static analysis: detekt with custom PMSS ruleset
- Run: `./gradlew test` (unit), `./gradlew connectedCheck` (instrumented)

### iOS (Swift 6)
- Framework: XCTest + XCUITest
- Coverage target: 80% line coverage minimum per module
- Snapshot testing: swift-snapshot-testing for UI components
- Linting: SwiftLint with PMSS config
- Run: `xcodebuild test -scheme PMSS`

### Backend (Java 21)
- Framework: JUnit 5 + Mockito + Spring Boot Test
- Coverage target: 85% line coverage minimum
- Integration tests: Testcontainers for Postgres, Redis, Kafka
- Contract tests: Spring Cloud Contract for SDK-backend API
- Run: `./gradlew test` (unit), `./gradlew integrationTest` (integration)

### ML Pipeline (Python 3.12+)
- Framework: pytest + pytest-cov
- Coverage target: 80% line coverage minimum
- Model tests: validate precision/recall thresholds per model
- Data tests: Great Expectations for data quality assertions
- Run: `pytest --cov=pmss_ml tests/`

---

## 7. Security Requirements

### Secrets Management
- Android: All secrets via `BuildConfig` fields injected at build time; no hardcoded secrets in source
- iOS: Secrets via `.xcconfig` files excluded from VCS; loaded into `Info.plist` at build time
- Backend: Secrets via environment variables or HashiCorp Vault; never in application config files
- CI/CD: GitHub Actions secrets; rotated quarterly

### Event Integrity
- Every `ThreatEvent` is signed with HMAC-SHA256 before transmission
- HMAC key is provisioned per `app_id` and rotated via backend API
- Signature covers all fields except `hmac_sha256` itself
- Signing algorithm:
  1. Serialize event as canonical JSON (sorted keys, no whitespace)
  2. Compute `HMAC-SHA256(canonical_json, hmac_key)`
  3. Set `hmac_sha256` field to hex-encoded result
- Backend validates HMAC on ingest; rejects invalid events with `403`

### Transport Security
- TLS 1.3 minimum for all SDK-to-backend communication
- Certificate pinning: SHA-256 pin of leaf + backup intermediate
- No cleartext HTTP traffic permitted (enforced via network security config)

### Data Privacy
- `device_hash` and `session_hash` are one-way hashes; raw values never leave the device
- PII is never included in `ThreatEvent` payloads
- Event data retention: configurable per tenant, default 90 days
- GDPR/CCPA compliant: data deletion API available

---

## 8. Code Style & Language Versions

### Kotlin 2.x (Android)
- Style: Official Kotlin coding conventions + detekt enforcement
- Coroutines: `kotlinx.coroutines` for all async work; no raw threads
- Null safety: No `!!` operator; use `requireNotNull()` with message if needed
- Serialization: `kotlinx-serialization-json` for JSON; no Gson/Moshi
- Minimum API level: 26 (Android 8.0)
- Target API level: 35 (latest stable)

### Swift 6 (iOS)
- Style: Swift API Design Guidelines + SwiftLint enforcement
- Concurrency: Swift structured concurrency (`async/await`, `Actor`)
- Error handling: Typed throws where applicable; no force unwraps
- Serialization: `Codable` protocol for all JSON models
- Minimum deployment target: iOS 16.0
- Xcode: Latest stable release

### Java 21 (Backend)
- Style: Google Java Style Guide
- Records: Use `record` types for DTOs and value objects
- Pattern matching: Use switch expressions with pattern matching
- Virtual threads: Use Project Loom virtual threads for I/O-bound work
- Framework: Spring Boot 3.x with Spring Security, Spring Data JPA
- Build: Gradle 8.x with Kotlin DSL (`build.gradle.kts`)

### Python 3.12+ (ML)
- Style: PEP 8 + Ruff linter/formatter
- Type hints: Required on all public functions and methods
- Dependency management: Poetry with `pyproject.toml`
- Notebooks: Jupyter for exploration only; production code in `.py` files

---

## 9. Git & CI Conventions

### Branching
- `main` - Production-ready code; protected branch
- `develop` - Integration branch; CI must pass
- `feature/<ticket-id>-<short-desc>` - Feature branches
- `fix/<ticket-id>-<short-desc>` - Bug fix branches
- `release/<version>` - Release preparation branches

### Commit Messages
- Format: Conventional Commits (`type(scope): description`)
- Types: `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `chore`, `ci`
- Scopes: module names (`appshield`, `backend`, `ml`, `ios`, `shared`, etc.)
- Example: `feat(ratshield): add C2 traffic detection via DNS analysis`

### CI Pipeline
- All PRs require: lint, build, unit tests, schema validation
- Merges to `develop`: + integration tests, coverage check
- Merges to `main`: + security scan (Snyk/Trivy), release artifacts

---

## 10. Schema Governance

- All shared data contracts live in `shared/schemas/`
- Schemas use JSON Schema draft 2020-12
- Schema changes require:
  1. Backward compatibility check (no removing required fields)
  2. `schema_version` bump in `security-event.schema.json`
  3. Approval from at least 2 reviewers
  4. Updated codegen for all platforms (Android, iOS, Backend)
- Code generation: JSON Schema -> Kotlin data classes, Swift Codable structs, Java records

---

## 11. Backend Admin Console & OTA Roadmap (Saved 2026-03-26)

### Priority Build Queue

1. **RAT Signature Updater (Port 8087)** — OTA threat signature distribution
   - Push new malware package names (like `app.xrbzv.wxedw`) without app update
   - SDK-side: ConfigManager already polls every 5min — add signature endpoint
   - Schema: versioned JSON with package list + HMAC signature
   - Highest impact — eliminates code changes for new dropper campaigns

2. **Console API (Port 8086)** — Admin dashboard backend
   - Routes already defined in k8s ingress: `/api/v1/analytics/*`, `/api/v1/dashboard/*`
   - Threat analytics queries, policy CRUD UI, device trust browsing
   - Multi-tenant RBAC (org/tenant hierarchy, admin/viewer roles)
   - Audit logging for policy changes

3. **Dashboard Frontend** — React/Next.js web UI
   - Real-time threat event stream (via Kafka/WebSocket)
   - Policy editor with per-module, per-threat-class granularity
   - Device trust score visualization
   - Malware signature management (add/remove packages instantly)
   - Session risk monitoring

### What's Already Built (Backend)
- Config Service (8081): Policy CRUD, versioning, HMAC signing, Redis cache ✅
- Event Bus (8082): Kafka ingestion, batch support, rate limiting ✅
- Auth Server (8083): FIDO2, TOTP, Cronto, Push Auth, OAuth 2.0 ✅
- Attestation Verifier (8084): Play Integrity, App Attest, Device Check ✅
- Infrastructure: PostgreSQL 16, Redis 7, Kafka 3.7, Prometheus, Grafana ✅

### Competitor Reference: OneSpan
- Has all of the above + web admin console + OTA signatures + ML analytics
- Key differentiator: their dashboard lets security teams respond to campaigns
  (like the `app.xrbzv.wxedw` dropper) in minutes without app updates

