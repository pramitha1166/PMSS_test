#!/usr/bin/env bash
# =============================================================================
# PMSS SBOM generator. Emits CycloneDX JSON for a given artefact using `syft`.
#
# Usage:
#   generate-sbom.sh <artefact> [<output.json>]
#
# Supported artefacts:
#   - Docker image:    ghcr.io/paymedia/pmss-config-service:1.0.0
#   - Backend JAR:     backend/config-service/target/app.jar
#   - Android AAR:     android/pmss-core/build/outputs/aar/pmss-core-release.aar
#   - iOS XCFramework: ios/build/PMSSCore.xcframework
#   - Directory tree:  backend/
# =============================================================================
set -euo pipefail

ARTEFACT="${1:-}"
OUTPUT="${2:-}"

if [[ -z "$ARTEFACT" ]]; then
  echo "Usage: $0 <artefact> [<output.json>]" >&2
  exit 2
fi

if [[ -z "$OUTPUT" ]]; then
  SAFE_NAME="$(echo "$ARTEFACT" | tr '/:' '__')"
  OUTPUT="sbom-${SAFE_NAME}.cdx.json"
fi

if ! command -v syft >/dev/null 2>&1; then
  cat >&2 <<EOF
ERROR: syft is not installed.

Install instructions:
  macOS:   brew install syft
  Linux:   curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin
  Docker:  docker run --rm -v "\$(pwd):/work" anchore/syft:latest /work/<artefact>

If your environment cannot install syft, hand-author an SBOM that conforms to
./sbom-manifest-template.json and have it signed off by the bank's security team.
EOF
  exit 3
fi

echo "Generating CycloneDX SBOM for: $ARTEFACT"
syft "$ARTEFACT" \
  -o cyclonedx-json="$OUTPUT" \
  --source-name "pmss" \
  --source-version "$(date -u +%Y%m%d)"

echo "SBOM written to: $OUTPUT"

# Flag risky licenses for bank review.
if command -v jq >/dev/null 2>&1; then
  echo ""
  echo "License audit (flagging copyleft):"
  jq -r '.components[]? | select(.licenses[]?.license.id // .licenses[]?.expression // "" | test("GPL|AGPL|LGPL"; "i")) | "  [BLOCKER] \(.name)@\(.version) — \(.licenses[0])"' "$OUTPUT" || true
fi
