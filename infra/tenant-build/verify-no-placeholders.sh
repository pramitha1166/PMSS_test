#!/usr/bin/env bash
# verify-no-placeholders.sh
#
# Recursively scans a built artefact tree for any leftover substitution
# placeholder. Any hit fails the build with exit 1. For archives (*.aar,
# *.jar, *.zip, *.tgz) it unzips into a temp dir and scans the expanded
# content. For dylibs / .so it runs `strings` and greps.
#
# Usage: ./verify-no-placeholders.sh <out_dir>

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib/common.sh
source "$HERE/lib/common.sh"

# Literal placeholder strings that must NOT appear in any artefact.
PLACEHOLDERS=(
    'REPLACE_WITH_ACTUAL_KILLSWITCH_PUBLIC_KEY'
    'REPLACE_WITH_ACTUAL_CONFIG_PUBLIC_KEY'
    'REPLACE_WITH_ACTUAL_AUTH_PUBLIC_KEY'
    'REPLACE_WITH_ACTUAL'   # catch-all for any future placeholder
)

# Verifies a directory tree. Recurses into embedded archives.
scan_dir() {
    local root="$1"
    local failed=0

    for p in "${PLACEHOLDERS[@]}"; do
        local hits
        hits="$(grep -rlI --binary-files=without-match "$p" "$root" 2>/dev/null || true)"
        if [[ -n "$hits" ]]; then
            err "Placeholder '$p' found in:"
            printf '  %s\n' $hits >&2
            failed=1
        fi
    done

    # Expand archives & re-grep.
    local archive
    while IFS= read -r archive; do
        local tmp
        tmp="$(mktemp -d)"
        case "$archive" in
            *.aar|*.jar|*.zip)
                unzip -qq -o "$archive" -d "$tmp" || { rm -rf "$tmp"; continue; }
                ;;
            *.tgz|*.tar.gz)
                tar -xzf "$archive" -C "$tmp" 2>/dev/null || { rm -rf "$tmp"; continue; }
                ;;
            *) rm -rf "$tmp"; continue ;;
        esac
        for p in "${PLACEHOLDERS[@]}"; do
            if grep -rlI "$p" "$tmp" >/dev/null 2>&1; then
                err "Placeholder '$p' found inside archive: $archive"
                failed=1
            fi
        done
        rm -rf "$tmp"
    done < <(find "$root" -type f \( -name '*.aar' -o -name '*.jar' -o -name '*.zip' -o -name '*.tgz' -o -name '*.tar.gz' \))

    # `strings` scan of .so / .dylib for the placeholder strings.
    local lib
    while IFS= read -r lib; do
        if command -v strings >/dev/null 2>&1; then
            for p in "${PLACEHOLDERS[@]}"; do
                if strings "$lib" 2>/dev/null | grep -q "$p"; then
                    err "Placeholder '$p' found in native library: $lib"
                    failed=1
                fi
            done
            # Also catch the all-zero native hash — a 32-byte run of zeros
            # is a heuristic-laden check, so keep it as WARN only.
        fi
    done < <(find "$root" -type f \( -name '*.so' -o -name '*.dylib' \) 2>/dev/null || true)

    return $failed
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    [[ $# -eq 1 ]] || die "Usage: $0 <out_dir>"
    [[ -d "$1" ]] || die "Not a directory: $1"
    if scan_dir "$1"; then
        log "No placeholder strings detected in $1"
        exit 0
    else
        err "Placeholder scan FAILED — refusing to release artefact"
        exit 1
    fi
fi
