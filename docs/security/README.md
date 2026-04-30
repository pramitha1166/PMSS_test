# PMSS Security Documentation

This directory collects the production cryptographic-operations documentation
for the PayMedia Mobile Security Suite (PMSS). It is the canonical reference
for the bank security team and the PMSS operator when generating, rotating,
or responding to compromise of PMSS signing keys.

## Contents

| Document | Audience | Purpose |
|----------|----------|---------|
| [KEY_CEREMONY.md](./KEY_CEREMONY.md) | Bank sec team + PMSS operator | Master document: the three PMSS keys (K-AUTH, K-CONFIG, K-KILL), generation, rotation, compromise impact, audit. |
| [TENANT_BUILD_PIPELINE.md](./TENANT_BUILD_PIPELINE.md) | Release engineering + security reviewer | How the per-tenant SDK build substitutes tenant-specific public keys and produces signed artefacts. |
| [COMPROMISE_RESPONSE.md](./COMPROMISE_RESPONSE.md) | PMSS operator on-call | Runbook: detect, contain, remediate, notify after suspected key compromise. |

## Related existing documentation

- [backend/docs/JWT_KEY_MGMT.md](../../backend/docs/JWT_KEY_MGMT.md) —
  operator procedures for the `console-api` JWT signing key (K-AUTH)
  including JWKS endpoint, resource-server configuration, and routine
  rotation. KEY_CEREMONY.md in this directory supersedes it for
  ceremony-level concerns but does not duplicate the JWKS plumbing
  details; cross-link only.

## Scope and non-goals

This documentation covers **three** long-lived asymmetric keys that form
the trust anchors of the PMSS platform:

1. **K-AUTH** — RSA-2048 JWT signing key used by `console-api`.
2. **K-CONFIG** — ECDSA P-256 policy signing key used by `config-service`.
3. **K-KILL** — ECDSA P-256 kill-switch signing key, held only on an
   air-gapped HSM.

Out of scope:

- Per-device keys generated inside AndroidKeystore / iOS Secure Enclave
  (these are provisioned at first SDK init and never leave the device).
- TLS server certificates (managed by the platform's standard PKI).
- HMAC keys used for event integrity (provisioned per `app_id` through
  the backend and rotated out-of-band; see `backend/docs/` for details).

## Review cadence

Every document in this directory must be reviewed and re-signed off by
the bank CISO at least annually, and within 10 business days of any key
generation, rotation, or compromise event.
