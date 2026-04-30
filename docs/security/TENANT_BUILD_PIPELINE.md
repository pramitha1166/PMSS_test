# PMSS Per-Tenant SDK Build Pipeline

**Audience:** PMSS release engineering, bank security reviewer.
**Related:** [KEY_CEREMONY.md](./KEY_CEREMONY.md) describes how the
tenant public keys arrive at the pipeline; this document describes how
the pipeline consumes them to produce deployable artefacts.

---

## Purpose

Every tenant (bank) that embeds the PMSS SDK receives a **separately
built** set of artefacts. The reason is trust isolation: each tenant's
SDK has the tenant's own K-AUTH, K-CONFIG, and K-KILL public keys baked
into the binary. Compromise of a shared key would otherwise spread to
every tenant at once.

This document describes the conceptual flow of the per-tenant pipeline.
Concrete scripts live in `infra/ci/tenant-build/`; they are implementation
and subject to change, so this document refers only to their contracts.

---

## Inputs

The pipeline consumes the following per-tenant inputs from the tenant's
secure vault. All inputs must be immutable for a given build; any change
requires a new build number.

| Input | Format | Source | Purpose |
|-------|--------|--------|---------|
| `tenant_auth_pubkey.der.b64` | Base64 of DER-encoded SPKI | K-AUTH ceremony | Embedded into SDK as `PMSSConfig.EMBEDDED_AUTH_PUBLIC_KEY_BASE64` |
| `tenant_config_pubkey.der.b64` | Base64 of DER-encoded SPKI | K-CONFIG ceremony | Embedded into SDK as `ConfigSignatureVerifier.EMBEDDED_PUBLIC_KEY_BASE64` |
| `tenant_killswitch_pubkey.der.b64` | Base64 of DER-encoded SPKI | K-KILL ceremony (air-gapped) | Embedded into SDK as `KillSwitchVerifier.EMBEDDED_PUBLIC_KEY_BASE64` |
| `tenant_killswitch_pubkey_sha256.hex` | Lower-case hex | K-KILL ceremony (air-gapped) | Patched into `pmss_ks_verify.c` `EXPECTED_PUBKEY_SHA256` |
| `tenant_metadata.json` | JSON | Operator | `{ "org_id", "org_slug", "bundle_id_android", "bundle_id_ios", "display_name" }` |
| `branding/` | Directory | Operator | Logos, theme colours, terms-of-service URLs for the admin console |
| `tenant_helm_values.yaml` | YAML | Operator | Deployment-specific config for the tenant's backend slice |

All inputs are retrieved via a signed short-lived token issued by the
pipeline's CI identity; inputs are never at rest on the CI worker disk
outside of the build's ephemeral workspace.

---

## Outputs

The pipeline produces four artefacts, each versioned and signed:

| Artefact | Format | Purpose |
|----------|--------|---------|
| `{tenant}-pmss-sdk-{version}.aar` | Android Archive | Embedded in the tenant's Android app |
| `{tenant}-pmss-sdk-{version}.xcframework.zip` | Swift XCFramework | Embedded in the tenant's iOS app |
| `{tenant}-admin-console-{version}.tar.gz` | Next.js static export | Served from the tenant's admin-console pod |
| `{tenant}-helm-chart-{version}.tgz` | Helm chart | Deploys the tenant's backend slice |

Each output is accompanied by:

- A `.sha256` file with the hex SHA-256 of the artefact.
- A `.sig` file containing a detached signature over the artefact, made
  with the build-pipeline key (see [Integrity](#integrity)).
- An SBOM (`.cdx.json`, CycloneDX format) enumerating every dependency
  and its version, with hashes.

---

## Steps

The pipeline is a single CI job that runs the following steps in order.
Failure of any step is a hard fail; no partial artefact is ever published.

### 1. Clone the base source

Check out a **tagged** release of the PMSS monorepo at the exact commit
SHA agreed in the tenant's contract. The commit SHA is logged into the
build manifest. The pipeline rejects any uncommitted changes.

### 2. Fetch tenant inputs

Pull the tenant inputs listed above from the vault, into the build
workspace. Verify their checksums against the tenant's ceremony record.
Refuse to proceed on mismatch.

### 3. Substitute placeholders

Apply the placeholder rewrites described in
[KEY_CEREMONY.md §Per-tenant substitution](./KEY_CEREMONY.md#per-tenant-substitution-in-the-sdk-build-pipeline):

- `PMSSConfig.EMBEDDED_AUTH_PUBLIC_KEY_BASE64`
- `ConfigSignatureVerifier.EMBEDDED_PUBLIC_KEY_BASE64`
- `KillSwitchVerifier.EMBEDDED_PUBLIC_KEY_BASE64`
- `pmss_ks_verify.c` `EXPECTED_PUBKEY_SHA256` (32-byte array literal)

For iOS, the equivalent Swift constants in `PMSSCore` are substituted
in the same step. For the admin-console Next.js bundle, the `tenant_metadata.json`
is rendered into a `config.ts` at build time.

### 4. Build

- **Android SDK:** `./gradlew :core:assembleRelease :<module>:assembleRelease ...` producing the tenant-labelled AAR.
- **iOS SDK:** `xcodebuild -scheme PMSS -configuration Release -archivePath ...` producing an XCFramework zipped for distribution.
- **Admin console:** `pnpm build && pnpm export` to produce the static bundle.
- **Helm chart:** `helm package infra/helm/pmss --values tenant_helm_values.yaml`.

### 5. Verification (placeholder-residue check)

After build, the pipeline greps **every** output artefact — including
unpacked AAR classes, the XCFramework binaries, Next.js bundle, and the
native `.so` files — for the tombstones:

- `REPLACE_WITH_ACTUAL` (any suffix)
- A placeholder native hash of 32 zero bytes (detected via a binary-
  pattern scan of `libpmss_core.so` looking for the `EXPECTED_PUBKEY_SHA256`
  symbol and checking its content is non-zero and matches
  `tenant_killswitch_pubkey_sha256.hex`).

The contract:

```
grep -r "REPLACE_WITH_ACTUAL" <output>/ ; # must return zero matches
```

Any non-zero exit fails the build hard. The failure message names the
file and offset so the release engineer can diagnose which substitution
step was skipped.

### 6. SBOM generation

Run `cyclonedx-gradle` (Android), `cyclonedx-swift` (iOS), and
`cyclonedx-npm` (console) to emit CycloneDX SBOMs. Also emit an SBOM for
the Helm chart, listing all container image digests.

### 7. Sign artefacts

Each artefact is signed with the **build-pipeline signing key**
(separate from K-AUTH / K-CONFIG / K-KILL; rotated every 6 months; held
in the CI secret store with HSM backing). The signature is detached,
ECDSA P-384, over the artefact SHA-256.

### 8. Publish

Upload each artefact, its `.sha256`, its `.sig`, and its SBOM to the
tenant's private artefact registry (Nexus/Artifactory, separate path
per tenant). Access to the registry path is restricted to the tenant's
integrator identities.

### 9. Record

Append a build-manifest record to the tenant's evidence register:

```
{
  "tenant": "...",
  "build_id": "...",
  "commit_sha": "...",
  "version": "...",
  "artefacts": [
    { "name": "...", "sha256": "...", "signed_by": "pipeline-v2" }
  ],
  "tenant_pubkey_fingerprints": {
    "k_auth": "sha256:...",
    "k_config": "sha256:...",
    "k_kill": "sha256:..."
  },
  "issued_at": "..."
}
```

The record is hash-chained into the F16 audit log as a
`BUILD_PUBLISHED` event.

---

## Verification (for the bank reviewer)

A bank security reviewer can independently verify that a deployed SDK
artefact matches a known-good build by:

1. Downloading the AAR from the tenant's registry.
2. Computing its SHA-256 and comparing to the `.sha256` file.
3. Verifying the `.sig` against the published build-pipeline public key.
4. Unpacking the AAR and confirming:
   - The `EMBEDDED_AUTH_PUBLIC_KEY_BASE64` in the compiled `PMSSConfig.class` matches the tenant's ceremony record.
   - The `EMBEDDED_PUBLIC_KEY_BASE64` in `ConfigSignatureVerifier.class` matches the tenant's ceremony record.
   - The `EMBEDDED_PUBLIC_KEY_BASE64` in `KillSwitchVerifier.class` matches the tenant's ceremony record.
   - The `EXPECTED_PUBKEY_SHA256` byte-array symbol inside `libpmss_core.so` matches the tenant's K-KILL pubkey SHA-256.
   - No occurrence of `REPLACE_WITH_ACTUAL` anywhere in the artefact.

Instructions for iOS XCFrameworks mirror the Android procedure using
`otool` / `strings` against the embedded framework binary.

---

## Integrity

- The **build-pipeline signing key** is a separate artefact-signing key,
  scoped narrowly to signing build outputs. It is not used for any
  runtime trust decision; it exists only to let consumers verify the
  artefact was produced by the authorized CI system.
- It is rotated every 6 months. Its public key is published at a
  well-known operator URL and in the bank's evidence register.
- CI workers are ephemeral; the signing key is fetched into memory at
  sign time and never touches the worker's disk.
- The pipeline itself runs on a hardened runner with attested identity;
  only runs from the expected branch (`release/*`) may sign.

---

## What this pipeline does NOT do

- It does **not** access or handle any private key from K-AUTH, K-CONFIG,
  or K-KILL. It only consumes the **public** halves.
- It does **not** decide tenant policy. Policy is signed separately by
  `config-service` at runtime with K-CONFIG.
- It does **not** issue activation tokens. Those are issued by
  `console-api` at runtime with K-AUTH.

Those runtime signing operations are intentionally kept out of the
build pipeline so that a compromise of the CI system cannot produce a
forged activation token or a forged policy.
