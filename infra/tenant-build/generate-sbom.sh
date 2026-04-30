#!/usr/bin/env bash
# generate-sbom.sh
#
# Emits a CycloneDX SBOM per artefact using `syft` if installed; otherwise
# falls back to a minimal JSON manifest listing discovered package files +
# their SHA-256 checksums.
#
# Usage: ./generate-sbom.sh <out_dir> <tenant_id>

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib/common.sh
source "$HERE/lib/common.sh"

fallback_manifest() {
    local target="$1"; local out_file="$2"
    log "SBOM fallback: listing files + sha256 for $target"
    {
        printf '{\n  "format": "pmss-minimal-sbom/1",\n  "target": "%s",\n  "entries": [\n' \
            "$target"
        local first=1
        while IFS= read -r f; do
            local sum
            if command -v shasum >/dev/null 2>&1; then
                sum="$(shasum -a 256 "$f" | awk '{print $1}')"
            else
                sum="$(sha256sum "$f" | awk '{print $1}')"
            fi
            local rel="${f#"$target"/}"
            if [[ $first -eq 0 ]]; then printf ',\n'; fi
            printf '    {"path": "%s", "sha256": "%s"}' "$rel" "$sum"
            first=0
        done < <(find "$target" -type f -size -5M | head -n 500)
        printf '\n  ]\n}\n'
    } > "$out_file"
}

run_syft() {
    local target="$1"; local out_file="$2"
    log "syft -o cyclonedx-json $target -> $out_file"
    syft "$target" -o cyclonedx-json="$out_file" --quiet
}

main() {
    local out="$1"; local tenant_id="$2"
    mkdir -p "$out/sbom"
    local have_syft=0
    command -v syft >/dev/null 2>&1 && have_syft=1 || \
        warn "syft not installed — using minimal SBOM fallback (install: https://github.com/anchore/syft)"

    local d
    for d in android ios frontend helm-chart; do
        local target="$out/$d"
        [[ -d "$target" ]] || continue
        local out_file="$out/sbom/${tenant_id}-${d}.cdx.json"
        if [[ $have_syft -eq 1 ]]; then
            run_syft "$target" "$out_file" \
                || fallback_manifest "$target" "$out_file"
        else
            fallback_manifest "$target" "$out_file"
        fi
    done
    log "SBOMs written to $out/sbom/"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    [[ $# -eq 2 ]] || die "Usage: $0 <out_dir> <tenant_id>"
    main "$@"
fi
