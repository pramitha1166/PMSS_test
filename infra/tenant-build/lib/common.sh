#!/usr/bin/env bash
# Shared helpers for the tenant-build pipeline.
# Sourced by the top-level scripts; never executed directly.

set -euo pipefail

# Colourless logging so output is safe to pipe into CI log collectors.
log()  { printf '[tenant-build] %s\n' "$*" >&2; }
warn() { printf '[tenant-build][WARN] %s\n' "$*" >&2; }
err()  { printf '[tenant-build][ERR]  %s\n' "$*" >&2; }
die()  { err "$*"; exit 1; }

# Portable in-place sed: GNU sed uses `sed -i`, BSD/macOS sed needs `sed -i ''`.
# Usage: portable_sed_i 's|foo|bar|g' file1 [file2 ...]
portable_sed_i() {
    local expr="$1"; shift
    if [[ "$(uname -s)" == "Darwin" ]]; then
        sed -i '' -e "$expr" "$@"
    else
        sed -i -e "$expr" "$@"
    fi
}

require_cmd() {
    local cmd="$1"; local hint="${2-}"
    if ! command -v "$cmd" >/dev/null 2>&1; then
        err "Required command not found: $cmd"
        [[ -n "$hint" ]] && err "  $hint"
        exit 1
    fi
}

# Reads a scalar from a YAML file via yq (v4+, mikefarah).
# Usage: yq_get <file> <path>  -- e.g. yq_get manifest.yaml '.tenant_id'
yq_get() {
    local file="$1"; local path="$2"
    yq -r "$path // \"\"" "$file"
}

# Hex-encode a file (raw bytes -> lowercase hex, no whitespace).
hex_of_file() {
    local f="$1"
    if command -v xxd >/dev/null 2>&1; then
        xxd -p -c 9999 "$f" | tr -d '\n'
    else
        od -An -vtx1 "$f" | tr -d ' \n'
    fi
}

# Absolutises a path relative to a reference directory. Works even when
# the path (or any parent) does not yet exist — we resolve componentwise
# rather than cd'ing into it.
abs_path() {
    local p="$1"; local base="${2:-$PWD}"
    if [[ -z "$p" ]]; then
        return 0
    fi
    if [[ "$p" != /* ]]; then
        p="$base/$p"
    fi
    # Manual normalisation: collapse ./ and ../
    local IFS='/'
    # shellcheck disable=SC2206
    local parts=($p)
    local norm=()
    local seg
    for seg in "${parts[@]}"; do
        case "$seg" in
            ''|'.') ;;
            '..')
                if [[ ${#norm[@]} -gt 0 ]]; then
                    unset 'norm[${#norm[@]}-1]'
                fi
                ;;
            *) norm+=("$seg") ;;
        esac
    done
    printf '/%s\n' "$(IFS=/; printf '%s' "${norm[*]}")"
}
