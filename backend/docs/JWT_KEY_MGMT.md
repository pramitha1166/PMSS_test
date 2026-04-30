# PMSS JWT Signing Key Management

This document describes operator-facing procedures for the RSA signing
key used by `console-api` to mint SDK activation JWTs. Downstream
services (`config-service`, `event-bus`) verify those tokens against
the public key published at the JWKS endpoint.

## Key location

| Property | Default |
|----------|---------|
| `pmss.jwt.signing-key-path` | `/var/lib/pmss/jwt-signing-key.pem` |
| `pmss.jwt.key-id` | `pmss-signing-key-v1` |

The `console-api` boot flow:

1. If the PEM file exists at `pmss.jwt.signing-key-path`, it is loaded
   and reused. Log line: `Loaded existing JWT signing key from ...`
2. Otherwise, a fresh 2048-bit RSA keypair is generated and written to
   disk with mode `0600`; the public half is persisted as
   `<path>.pub.pem` for operator visibility. Log line:
   `Generated fresh JWT signing key at ...`

**In production**: mount a persistent volume (or Kubernetes Secret)
containing the PEM at the configured path before starting the pod. Do
not rely on auto-generation in prod, as it will differ across replicas
and invalidate tokens on any restart with ephemeral storage.

## JWKS endpoint

`console-api` exposes:

```
GET /.well-known/jwks.json
```

Unauthenticated, cached for 1 hour (`Cache-Control: max-age=3600`).
Only the public key is returned.

## Resource-server configuration

`config-service` and `event-bus` are configured via:

- `pmss.console.jwks-uri` (or the Spring-standard
  `spring.security.oauth2.resourceserver.jwt.jwk-set-uri`): full URL of
  the JWKS endpoint. Default: `http://console-api:8086/.well-known/jwks.json`.
- `pmss.jwt.issuer`: expected `iss` claim. Default: `pmss.paymedia.lk`.

At deploy time, set `PMSS_CONSOLE_JWKS_URI` on both services so they
can reach `console-api` over the service mesh (e.g.
`https://console-api.internal.pmss.paymedia.lk/.well-known/jwks.json`).

Spring's `NimbusJwtDecoder` caches the fetched JWKS for 5 minutes by
default; no manual refresh is required after key rotation.

## Rotation

1. Generate a new keypair offline:
   ```
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
       -out jwt-signing-key.pem
   chmod 600 jwt-signing-key.pem
   ```
2. Bump `pmss.jwt.key-id` (e.g. `pmss-signing-key-v2`).
3. Replace the PEM at `pmss.jwt.signing-key-path`.
4. Restart `console-api`.
5. SDKs receive new activation tokens on their next issuance; tokens
   already in the wild remain valid until their `exp` (default 365 d).
6. Resource servers pick up the new public key automatically on their
   next JWKS refresh (up to 5 minutes).

To force immediate revocation of outstanding tokens, also purge the
public key from the JWKS by shortening its validity before rotation.

## Security properties enforced

- `hmac_sha256` style blind-trust tokens are rejected; every bearer
  token goes through signature, issuer, and expiry validation.
- Activation tokens carry `scope: sdk.client`, yielding the
  `SCOPE_SDK_CLIENT` Spring authority. `SCOPE_CONSOLE_ADMIN` is reserved
  for console-issued tokens (separate flow, not in scope for F2).
- `config-service` enforces tenant binding: the JWT's `pmss.app_id`
  must match the `{appId}` path variable on `/api/v1/policy/**`.
- `event-bus` enforces tenant binding at the controller: the JWT's
  `pmss.app_id` must equal the `appId` field inside every event body.
