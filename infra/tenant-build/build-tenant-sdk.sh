#!/usr/bin/env bash
# build-tenant-sdk.sh — master script for the PMSS per-tenant white-label
# build pipeline.
#
# Inputs:
#   $1 = path to a tenant manifest YAML (see examples/directpay.yaml)
#
# Outputs:
#   $output_dir/ containing:
#     android/*.aar        — signed AARs per module (if Android toolchain present)
#     android-aars.zip     — zip bundle for Maven publish
#     ios/PMSS.xcframework — iOS SDK (Darwin host only)
#     frontend/            — white-labeled admin console (source + .next build)
#     helm-chart/          — packaged helm charts
#     sbom/*.cdx.json      — CycloneDX SBOMs per artefact
#     signatures/*.sig     — ECDSA/RSA provenance signatures
#     RELEASE_MANIFEST.txt(.sig)
#     build-manifest.json  — success manifest for the CI job
#
# See README.md for end-to-end usage.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib/common.sh
source "$HERE/lib/common.sh"

# ---------------------------------------------------------------------------
PMSS_ROOT="$(cd "$HERE/../.." && pwd)"

usage() {
    cat >&2 <<EOF
Usage: $0 <tenant-manifest.yaml>

Builds white-labeled PMSS artefacts for a single tenant. See
infra/tenant-build/README.md for the manifest schema.
EOF
    exit 2
}

[[ $# -eq 1 ]] || usage
MANIFEST="$1"
[[ -f "$MANIFEST" ]] || die "Manifest not found: $MANIFEST"
MANIFEST="$(cd "$(dirname "$MANIFEST")" && pwd)/$(basename "$MANIFEST")"

require_cmd yq "Install via: brew install yq (macOS) | snap install yq (Linux)"
require_cmd rsync
require_cmd openssl

# ---- Read manifest ----
TENANT_ID="$(yq_get "$MANIFEST" '.tenant_id')"
VERSION="$(yq_get "$MANIFEST" '.version')"
DISPLAY_NAME="$(yq_get "$MANIFEST" '.display_name')"
OUTPUT_DIR_RAW="$(yq_get "$MANIFEST" '.output_dir')"

[[ -n "$TENANT_ID"       ]] || die "manifest.tenant_id is required"
[[ -n "$VERSION"         ]] || die "manifest.version is required"
[[ -n "$OUTPUT_DIR_RAW"  ]] || die "manifest.output_dir is required"

MANIFEST_DIR="$(cd "$(dirname "$MANIFEST")" && pwd)"
OUTPUT_DIR="$(abs_path "$OUTPUT_DIR_RAW" "$MANIFEST_DIR")"

log "Tenant        : $TENANT_ID ($DISPLAY_NAME)"
log "Version       : $VERSION"
log "Manifest      : $MANIFEST"
log "Output dir    : $OUTPUT_DIR"
log "PMSS source   : $PMSS_ROOT"

# ---- Validate referenced files ----
for kp in \
    '.keys.kill_switch_pub_der_base64_path' \
    '.keys.kill_switch_pub_sha256_path' \
    '.keys.config_pub_der_base64_path' \
    '.keys.auth_pub_der_base64_path'
do
    p="$(yq_get "$MANIFEST" "$kp")"
    [[ -n "$p" ]] || die "manifest${kp} is required"
    abs="$(abs_path "$p" "$MANIFEST_DIR")"
    [[ -s "$abs" ]] || die "Key file missing or empty: $abs (from ${kp})"
done

# ---- Stage fresh worktree ----
STAGE="$OUTPUT_DIR"
SRC="$STAGE/src"
rm -rf "$STAGE"
mkdir -p "$SRC"
log "Staging worktree into $SRC (rsync -a excluding build dirs/.git/node_modules)"
rsync -a \
    --exclude '.git' \
    --exclude 'node_modules' \
    --exclude 'build' \
    --exclude '.gradle' \
    --exclude 'out' \
    --exclude 'dist' \
    --exclude '.next' \
    --exclude '*.xcframework' \
    --exclude '.claude' \
    "$PMSS_ROOT/" "$SRC/"

# ---- Substitute SDK placeholders ----
log "Applying SDK placeholder substitutions..."
"$HERE/substitute-sdk-placeholders.sh" "$SRC" "$MANIFEST"

# ---- Substitute frontend branding ----
log "Applying frontend branding..."
"$HERE/substitute-branding.sh" "$SRC" "$MANIFEST"

# ---- Pre-build sanity scan: no placeholders in *source* now ----
log "Pre-build placeholder scan on substituted source..."
if grep -rln --include='*.kt' --include='*.swift' --include='*.c' --include='*.h' \
     -E 'REPLACE_WITH_ACTUAL_(KILLSWITCH|CONFIG|AUTH)_PUBLIC_KEY' "$SRC" \
     | grep -Ev '/test/|/Tests/|/androidTest/' >/dev/null; then
    die "Placeholder strings still present in production source after substitution"
fi

# ---- Build artefacts ----
ARTEFACTS="$STAGE/artefacts"
mkdir -p "$ARTEFACTS"
log "Building artefacts into $ARTEFACTS"
"$HERE/build-artefacts.sh" "$SRC" "$ARTEFACTS"

# ---- Post-build placeholder scan (the critical gate) ----
log "Post-build placeholder scan on $ARTEFACTS"
"$HERE/verify-no-placeholders.sh" "$ARTEFACTS"

# ---- SBOMs ----
"$HERE/generate-sbom.sh" "$ARTEFACTS" "$TENANT_ID"

# ---- Sign outputs ----
"$HERE/sign-outputs.sh" "$ARTEFACTS"

# ---- Success manifest ----
BUILD_ID="$(date -u +%Y%m%dT%H%M%SZ)-$TENANT_ID-$VERSION"
MANIFEST_JSON="$ARTEFACTS/build-manifest.json"
python3 - "$MANIFEST_JSON" "$BUILD_ID" "$TENANT_ID" "$VERSION" "$DISPLAY_NAME" "$ARTEFACTS" <<'PY'
import json, os, sys, hashlib, pathlib
out, build_id, tenant, version, display, artefacts = sys.argv[1:7]
files = []
for root, _, names in os.walk(artefacts):
    for n in names:
        p = pathlib.Path(root) / n
        if p.name == 'build-manifest.json':
            continue
        try:
            data = p.read_bytes()
        except OSError:
            continue
        files.append({
            "path": str(p.relative_to(artefacts)),
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        })
pathlib.Path(out).write_text(json.dumps({
    "build_id": build_id,
    "tenant_id": tenant,
    "version": version,
    "display_name": display,
    "artefact_count": len(files),
    "artefacts": files,
}, indent=2))
PY

log "==========================================================="
log " BUILD OK"
log "   build_id : $BUILD_ID"
log "   artefacts: $ARTEFACTS"
log "   manifest : $MANIFEST_JSON"
log "==========================================================="
