#!/usr/bin/env bash
# sign-outputs.sh
#
# Signs each release artefact with the BUILD-PIPELINE private key (path
# from $PMSS_BUILD_PIPELINE_KEY). Writes a .sig sidecar file containing
# a raw DER ECDSA signature (or RSA — whatever the key type is).
#
# NOTE: the build-pipeline key is NOT one of the three tenant keys
# (K-AUTH, K-CONFIG, K-KILL). It exists solely to attest provenance of
# the CI-produced artefacts. Its public half is published alongside the
# release manifest so operators can verify.
#
# Usage: ./sign-outputs.sh <out_dir>

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib/common.sh
source "$HERE/lib/common.sh"

main() {
    local out="$1"
    local key="${PMSS_BUILD_PIPELINE_KEY:-}"
    if [[ -z "$key" ]]; then
        # Default for the demo: the dummy pipeline key committed alongside
        # the example tenant. Operators MUST override this env var in CI.
        local fallback="$HERE/examples/example-keys/build-pipeline.key.pem"
        if [[ -f "$fallback" ]]; then
            warn "PMSS_BUILD_PIPELINE_KEY unset; using demo key $fallback"
            key="$fallback"
        else
            die "PMSS_BUILD_PIPELINE_KEY is not set and no fallback demo key exists."
        fi
    fi
    [[ -f "$key" ]] || die "Build-pipeline signing key not readable: $key"

    require_cmd openssl

    log "Signing release artefacts with $(basename "$key")"
    local sigdir="$out/signatures"
    mkdir -p "$sigdir"
    local f
    # Sign every top-level artefact: zipped AAR bundles, XCFrameworks
    # (as .tar), helm chart tarballs, and a manifest of the frontend.
    while IFS= read -r f; do
        # Skip files inside signatures/ itself (re-runs).
        case "$f" in "$sigdir"/*) continue ;; esac
        local rel="${f#"$out"/}"
        local sig="$sigdir/${rel//\//__}.sig"
        mkdir -p "$(dirname "$sig")"
        openssl dgst -sha256 -sign "$key" -out "$sig" "$f"
        log "  signed $rel"
    done < <(find "$out" -maxdepth 2 -type f \
                \( -name '*.zip' -o -name '*.tar' -o -name '*.tgz' \
                   -o -name '*.tar.gz' -o -name '*.aar' -o -name '*.json' \))

    # Also emit a roll-up manifest of all sha256 sums signed.
    local manifest="$out/RELEASE_MANIFEST.txt"
    (
        cd "$out"
        if command -v shasum >/dev/null 2>&1; then
            find . -maxdepth 3 -type f ! -path './signatures/*' ! -name 'RELEASE_MANIFEST*' \
                -exec shasum -a 256 {} \; | sort -k2
        else
            find . -maxdepth 3 -type f ! -path './signatures/*' ! -name 'RELEASE_MANIFEST*' \
                -exec sha256sum {} \; | sort -k2
        fi
    ) > "$manifest"
    openssl dgst -sha256 -sign "$key" -out "${manifest}.sig" "$manifest"
    log "Release manifest + signature: $manifest(.sig)"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    [[ $# -eq 1 ]] || die "Usage: $0 <out_dir>"
    main "$@"
fi
