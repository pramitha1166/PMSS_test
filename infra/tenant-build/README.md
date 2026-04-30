# PMSS Per-Tenant White-Label Build Pipeline

CI scripts that turn a tenant's **public** key material + branding into
signed, white-labeled PMSS artefacts (Android AAR bundle, iOS
XCFramework, admin console, Helm chart).

**Private keys never enter this pipeline.** The K-AUTH / K-CONFIG /
K-KILL private keys live on air-gapped HSMs (see
`docs/security/KEY_CEREMONY.md`). Only DER-encoded public keys and the
SHA-256 of the K-KILL public key are provisioned to the build host.

---

## TL;DR

```bash
cd infra/tenant-build
./build-tenant-sdk.sh examples/directpay.yaml
# -> out/directpay-demo/artefacts/
```

After a successful run, `artefacts/` contains:

```
artefacts/
├── android/          (+ android-aars.zip if Android toolchain present)
├── ios/              (PMSS.xcframework on Darwin + xcodebuild)
├── frontend/         (white-labeled Next.js admin console)
├── helm-chart/       (copied + packaged charts if helm CLI present)
├── sbom/             (CycloneDX JSON per artefact)
├── signatures/       (.sig files for every artefact)
├── RELEASE_MANIFEST.txt(.sig)
└── build-manifest.json
```

---

## Inputs

### Manifest YAML

See `examples/directpay.yaml`. Fields:

| Field                                   | Description                                     |
|-----------------------------------------|-------------------------------------------------|
| `tenant_id`                             | Slug used in paths + console-api rows           |
| `version`                               | SemVer string or calver                         |
| `display_name`                          | Human display name for branding                 |
| `bundle_id_android` / `bundle_id_ios`   | App bundle identifiers                          |
| `primary_color`                         | OKLCH or hex string for Tailwind --primary      |
| `logo_path`                             | Optional .png / .svg path                       |
| `internal_hostname`                     | Optional FQDN to substitute for `pmss.paymedia.lk` |
| `keys.kill_switch_pub_der_base64_path`  | Base64 DER of K-KILL public key                 |
| `keys.kill_switch_pub_sha256_path`      | Raw 32-byte SHA-256 of the DER                  |
| `keys.config_pub_der_base64_path`       | Base64 DER of K-CONFIG public key               |
| `keys.auth_pub_der_base64_path`         | Base64 DER of K-AUTH public key                 |
| `output_dir`                            | Where to stage + write outputs                  |

### Where the key files come from

From the tenant's key ceremony (`docs/security/KEY_CEREMONY.md`):

```
tenant_killswitch_pubkey.der.b64    <- K-KILL ceremony (air-gapped)
tenant_killswitch_pubkey_sha256.bin <- K-KILL ceremony (air-gapped)
tenant_config_pubkey.der.b64        <- K-CONFIG ceremony
tenant_auth_pubkey.der.b64          <- K-AUTH ceremony
```

Transport these to the build host over an authenticated channel. Their
SHA-256 fingerprints are kept in the operator's evidence register and
compared against the artefact post-build.

### Prerequisites on the build host

| Tool       | Why                                        | Install                       |
|------------|--------------------------------------------|-------------------------------|
| `yq` v4+   | Manifest parsing                           | `brew install yq`             |
| `openssl`  | Artefact signing                           | usually preinstalled          |
| `rsync`    | Stage worktree                             | usually preinstalled          |
| `python3`  | Safe C-array + JSON generation             | usually preinstalled          |
| `npm` 20+  | Frontend build                             | nodejs.org                    |
| `helm`     | Chart packaging (optional)                 | helm.sh/docs/intro/install    |
| `syft`     | CycloneDX SBOM (optional, falls back)      | github.com/anchore/syft       |
| Android SDK| Native / Kotlin AAR build                  | set `ANDROID_HOME`            |
| Xcode CLT  | iOS XCFramework build (Darwin only)        | `xcode-select --install`      |

If Android / Xcode aren't available the pipeline WARNs and continues.
Frontend + Helm ALWAYS succeed on a stock developer laptop.

---

## Outputs: how a bank integrates each artefact

| Artefact                      | Tenant-side integration                                                  |
|-------------------------------|--------------------------------------------------------------------------|
| `android/*.aar` + Maven zip   | Publish to tenant's internal Maven repo; bank app adds `implementation`  |
| `ios/PMSS.xcframework`        | Drop into tenant Xcode project, or publish via private SPM registry      |
| `frontend/` white-label build | Deploy to tenant's admin-console host (`next start` or static export)    |
| `helm-chart/*.tgz`            | `helm install pmss ./pmss-X.Y.Z.tgz` into tenant's k8s cluster           |
| `build-manifest.json`         | Commit to operator's release evidence store                              |
| `signatures/*.sig`            | Ship alongside artefacts; tenant verifies with build-pipeline pubkey     |

---

## What this pipeline does NOT do

- **Sign the Android APK / iOS `.ipa` for Play Store / App Store**. Those
  signatures are applied by the tenant from their own upload keys.
- **Perform the key ceremony itself**. Keys are generated off-host
  (air-gapped, per `KEY_CEREMONY.md`). This pipeline only consumes
  the public halves.
- **Run a pen test, SAST, or compliance scan**. Hook those into CI
  separately (`sonar-project.properties`, Snyk, Trivy).
- **Publish artefacts to an external registry**. The pipeline emits
  local files only; the operator's release workflow handles upload.

---

## Build-pipeline signing key: storage & rotation

The `sign-outputs.sh` step signs every artefact with the **build-pipeline
signing key**, whose path comes from `$PMSS_BUILD_PIPELINE_KEY`.

- **This key is NOT one of the three tenant keys (K-AUTH / K-CONFIG /
  K-KILL)**. It exists solely to attest that a given artefact came out
  of the PMSS CI pipeline, so operators and tenants can detect a
  replaced or tampered AAR/XCFramework before installing.
- **Where to store it**:
  - CI — as a GitHub Actions Environment secret (`PMSS_BUILD_PIPELINE_KEY`),
    loaded into a temp file at run time and wiped on completion.
  - Self-hosted runner — on the runner's encrypted disk, mode `0600`,
    owned by the `pmss-ci` service user.
  - Production — ideally in an HSM or a cloud KMS (AWS KMS, GCP KMS,
    HashiCorp Vault Transit) with `openssl` replaced by the KMS
    signer; `sign-outputs.sh` is the only script that needs changing.
- **Public half**: published in the release manifest at
  `https://<operator-site>/.well-known/pmss-build-pipeline.pem` so any
  downstream party can verify signatures without contacting the
  operator. Also baked into the tenant onboarding document.
- **Rotation**: every **6 months** on a schedule, plus immediate
  rotation on any suspected compromise of the CI runner. Rotation
  steps:
  1. Generate the new keypair in the KMS / HSM.
  2. Publish the new public key at the well-known URL alongside the
     previous one with an overlap window of 30 days.
  3. Update `$PMSS_BUILD_PIPELINE_KEY` to point at the new private
     half. No SDK re-release is required — this key never ships inside
     the SDK.
  4. After the overlap window, retire the old public key.
- **Operational hygiene**: the key is the only secret touched by
  `sign-outputs.sh`; every other operation in the pipeline works with
  public material and can run on a fully-public build runner.

---

## Layout

```
infra/tenant-build/
├── build-tenant-sdk.sh          (master)
├── substitute-sdk-placeholders.sh
├── substitute-branding.sh
├── build-artefacts.sh
├── verify-no-placeholders.sh
├── generate-sbom.sh
├── sign-outputs.sh
├── lib/common.sh                (shared shell helpers)
├── examples/
│   ├── directpay.yaml           (demo tenant)
│   └── example-keys/            (DEMO ONLY keypairs, committed)
└── README.md                    (this file)
```
