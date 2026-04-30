# PMSS SBOM Policy

## When to regenerate

| Trigger | Artefacts | Owner |
|---|---|---|
| Every release (any PMSS version bump) | All backend service images, Android AAR, iOS XCFramework | Release engineer |
| Quarterly baseline refresh | Running production images | Platform team |
| After any CVE advisory affecting a dep | The affected service only | Security on-call |
| At customer onboarding | Final shipped artefacts for that tenant | Account engineer |

## Generating

```bash
./generate-sbom.sh ghcr.io/paymedia/pmss-config-service:1.0.0
./generate-sbom.sh android/pmss-core/build/outputs/aar/pmss-core-release.aar
./generate-sbom.sh ios/build/PMSSCore.xcframework
./generate-sbom.sh backend/config-service/target/app.jar
```

Output is written to the working directory as `sbom-<artefact>.cdx.json`.

## If syft is unavailable

Some bank environments (air-gapped, no outbound internet) cannot install syft.
In that case:

1. Copy `sbom-manifest-template.json`.
2. Fill in the `components[]` array manually from the build tool's dep report:
   - Backend: `./gradlew :service:dependencies --configuration runtimeClasspath`
   - Android: `./gradlew :module:dependencies`
   - iOS: `swift package show-dependencies`
3. Validate with the CycloneDX CLI: `cyclonedx validate --input-file sbom.json`.
4. Submit to the approver in §Approval below.

## Approval workflow

Every SBOM must be approved before any PMSS artefact ships to the bank:

1. **Engineering review** (PMSS platform lead) — confirms the SBOM matches the build.
2. **Legal review** (bank's legal team) — confirms license compatibility with the
   bank's open-source policy. Must sign off in writing.
3. **Security review** (bank's AppSec team) — runs the SBOM through their SCA tool
   (Black Duck, Snyk, Dependency-Track) and signs off on vulnerability posture.

The signed-off SBOM is archived alongside the artefact in the release bundle.

## License policy

`generate-sbom.sh` automatically flags any `GPL*` / `AGPL*` / `LGPL*` license as a
`[BLOCKER]`. This is a hard stop for most banks — AGPL in particular is
incompatible with closed-source distribution.

| License | Status | Rationale |
|---|---|---|
| Apache-2.0, MIT, BSD-2/3 | ALLOW | Permissive, no distribution obligations. |
| MPL-2.0, EPL-2.0 | ALLOW | File-level copyleft; does not taint the app. |
| LGPL-2.1, LGPL-3.0 | REVIEW | Dynamic-link only; static linking prohibited. |
| GPL-2.0, GPL-3.0, AGPL-3.0 | BLOCK | Strong copyleft — cannot distribute closed-source. |
| Proprietary / unknown | BLOCK | Requires written exception from bank legal. |

## Supply-chain hardening (roadmap)

- Sign SBOMs with `cosign attest --predicate <sbom.json>`.
- Attach SBOM attestations to container images in the registry.
- Verify at deploy time via a Kubernetes admission controller (`cosign-webhook`
  or `kyverno` with a `verifyImages` policy).
