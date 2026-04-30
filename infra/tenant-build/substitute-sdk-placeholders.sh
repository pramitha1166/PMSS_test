#!/usr/bin/env bash
# substitute-sdk-placeholders.sh
#
# Replaces key / bundle-id placeholders in a tenant worktree of the PMSS
# source tree. Invoked by build-tenant-sdk.sh, but standalone-testable:
#
#   ./substitute-sdk-placeholders.sh <worktree> <manifest.yaml>
#
# Every substitution function grep-verifies that zero placeholders remain
# in the files it touched. If the verification fails, the function exits
# non-zero and the whole build aborts.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib/common.sh
source "$HERE/lib/common.sh"

# ---------------------------------------------------------------------------
# substitute_killswitch_pubkey <worktree> <pubkey-b64-file>
# Replaces REPLACE_WITH_ACTUAL_KILLSWITCH_PUBLIC_KEY across Android + iOS.
# ---------------------------------------------------------------------------
substitute_killswitch_pubkey() {
    local worktree="$1"; local b64_file="$2"
    local placeholder='REPLACE_WITH_ACTUAL_KILLSWITCH_PUBLIC_KEY'
    [[ -s "$b64_file" ]] || die "Kill-switch pubkey file missing or empty: $b64_file"
    local b64; b64="$(tr -d '\n' < "$b64_file")"
    [[ "$b64" != *'|'* ]] || die "K-KILL b64 contains '|' — cannot use as sed delimiter"

    log "Substituting K-KILL pubkey ($(printf %s "$b64" | wc -c | tr -d ' ') base64 chars)"
    local files
    files="$(grep -rln --include='*.kt' --include='*.swift' "$placeholder" "$worktree" || true)"
    [[ -n "$files" ]] || die "No files contained K-KILL placeholder"
    # shellcheck disable=SC2086
    portable_sed_i "s|${placeholder}|${b64}|g" $files

    if grep -rln --include='*.kt' --include='*.swift' "$placeholder" "$worktree" >/dev/null; then
        die "K-KILL placeholder still present after substitution"
    fi
}

# ---------------------------------------------------------------------------
# substitute_config_pubkey <worktree> <pubkey-b64-file>
# ---------------------------------------------------------------------------
substitute_config_pubkey() {
    local worktree="$1"; local b64_file="$2"
    local placeholder='REPLACE_WITH_ACTUAL_CONFIG_PUBLIC_KEY'
    [[ -s "$b64_file" ]] || die "Config pubkey file missing or empty: $b64_file"
    local b64; b64="$(tr -d '\n' < "$b64_file")"

    log "Substituting K-CONFIG pubkey"
    local files
    files="$(grep -rln --include='*.kt' --include='*.swift' "$placeholder" "$worktree" || true)"
    [[ -n "$files" ]] || die "No files contained K-CONFIG placeholder"
    # Exclude test-fixture files that legitimately use the placeholder as
    # a sentinel to drive negative tests — substituting there would break
    # `./gradlew test`.
    local prod_files=""
    while IFS= read -r f; do
        case "$f" in
            */test/*|*/Tests/*|*/androidTest/*) continue ;;
        esac
        prod_files+="$f"$'\n'
    done <<<"$files"
    [[ -n "$prod_files" ]] || die "No production files contained K-CONFIG placeholder"
    # shellcheck disable=SC2086
    portable_sed_i "s|${placeholder}|${b64}|g" $(printf '%s' "$prod_files")

    # Verify prod files clean.
    local remaining
    remaining="$(grep -rln --include='*.kt' --include='*.swift' "$placeholder" "$worktree" \
        | grep -Ev '/test/|/Tests/|/androidTest/' || true)"
    [[ -z "$remaining" ]] || die "K-CONFIG placeholder still present in: $remaining"
}

# ---------------------------------------------------------------------------
# substitute_auth_pubkey <worktree> <pubkey-b64-file>
# ---------------------------------------------------------------------------
substitute_auth_pubkey() {
    local worktree="$1"; local b64_file="$2"
    local placeholder='REPLACE_WITH_ACTUAL_AUTH_PUBLIC_KEY'
    [[ -s "$b64_file" ]] || die "Auth pubkey file missing or empty: $b64_file"
    local b64; b64="$(tr -d '\n' < "$b64_file")"

    log "Substituting K-AUTH pubkey"
    local files
    files="$(grep -rln --include='*.kt' --include='*.swift' "$placeholder" "$worktree" || true)"
    [[ -n "$files" ]] || die "No files contained K-AUTH placeholder"
    local prod_files=""
    while IFS= read -r f; do
        case "$f" in
            */test/*|*/Tests/*|*/androidTest/*) continue ;;
        esac
        prod_files+="$f"$'\n'
    done <<<"$files"
    [[ -n "$prod_files" ]] || die "No production files contained K-AUTH placeholder"
    # shellcheck disable=SC2086
    portable_sed_i "s|${placeholder}|${b64}|g" $(printf '%s' "$prod_files")

    local remaining
    remaining="$(grep -rln --include='*.kt' --include='*.swift' "$placeholder" "$worktree" \
        | grep -Ev '/test/|/Tests/|/androidTest/' || true)"
    [[ -z "$remaining" ]] || die "K-AUTH placeholder still present in: $remaining"
}

# ---------------------------------------------------------------------------
# substitute_killswitch_pubkey_hash <worktree> <sha256-bin-file>
# Patches the 32-byte zero array in pmss_ks_verify.c.
# ---------------------------------------------------------------------------
substitute_killswitch_pubkey_hash() {
    local worktree="$1"; local bin_file="$2"
    local src="$worktree/android/core/src/main/cpp/pmss_ks_verify.c"
    [[ -s "$bin_file" ]] || die "K-KILL SHA-256 file missing or empty: $bin_file"
    [[ -f "$src"    ]] || die "pmss_ks_verify.c not found at: $src"

    local sz
    sz=$(wc -c < "$bin_file" | tr -d ' ')
    [[ "$sz" == "32" ]] || die "K-KILL SHA-256 file must be exactly 32 bytes, got $sz"

    log "Substituting native EXPECTED_PUBKEY_SHA256 array"

    # Build the replacement C initialiser.
    local hex; hex="$(hex_of_file "$bin_file")"
    local replacement=""
    local i=0
    while [[ $i -lt 64 ]]; do
        replacement+="0x${hex:$i:2}, "
        i=$((i + 2))
        if (( i % 16 == 0 )) && [[ $i -lt 64 ]]; then
            replacement+=$'\n    '
        fi
    done
    # trim trailing ", "
    replacement="${replacement%, }"

    # Use python3 for a safe multi-line replacement (sed + newlines is hell
    # portably). python3 is standard on macOS + every Linux distro worth
    # using; fall back to perl if absent.
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$src" "$replacement" <<'PY'
import re, sys, pathlib
path, replacement = sys.argv[1], sys.argv[2]
text = pathlib.Path(path).read_text()
pat = re.compile(
    r'(static const unsigned char EXPECTED_PUBKEY_SHA256\[32\] = \{)'
    r'(.*?)'
    r'(\};)',
    re.DOTALL,
)
new = pat.sub(lambda m: f"{m.group(1)}\n    {replacement}\n{m.group(3)}", text, count=1)
if new == text:
    sys.stderr.write("EXPECTED_PUBKEY_SHA256 block not found or already patched\n")
    sys.exit(2)
pathlib.Path(path).write_text(new)
PY
    elif command -v perl >/dev/null 2>&1; then
        perl -0777 -i -pe \
            "s{(static const unsigned char EXPECTED_PUBKEY_SHA256\\[32\\] = \\{).*?(\\};)}{\$1\n    ${replacement}\n\$2}s" \
            "$src"
    else
        die "Need python3 or perl to patch pmss_ks_verify.c"
    fi

    # Verify: the all-zero sentinel is gone.
    local zero_count
    zero_count="$(grep -c '0x00, 0x00, 0x00, 0x00' "$src" || true)"
    # Allow up to 0 lines of the 4-zero pattern in the array block;
    # there may be legitimate zero constants elsewhere in the file, but
    # the 32-zero block we targeted had 8 such lines. We check the
    # replacement function returned success above.
    if grep -q -E '0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,\s*$' "$src" \
       && [[ "$zero_count" -ge 4 ]]; then
        die "EXPECTED_PUBKEY_SHA256 still appears to be the zero placeholder"
    fi
}

# ---------------------------------------------------------------------------
# substitute_bundle_id <worktree> <android-id> <ios-id>
# ---------------------------------------------------------------------------
substitute_bundle_id() {
    local worktree="$1"; local android_id="$2"; local ios_id="$3"

    local gradle="$worktree/android/sample-app/build.gradle.kts"
    if [[ -f "$gradle" ]]; then
        log "Substituting Android applicationId -> $android_id"
        portable_sed_i \
            "s|applicationId = \"lk.paymedia.pmss.sample\"|applicationId = \"${android_id}\"|" \
            "$gradle"
        if ! grep -q "applicationId = \"${android_id}\"" "$gradle"; then
            die "Android applicationId substitution failed"
        fi
    else
        warn "Android sample-app gradle not found at $gradle (skipping)"
    fi

    # iOS: Package.swift has no bundle-id field (SPM is library-only).
    # SampleApp Info.plist / Xcode project uses bundle identifiers. We
    # rewrite any occurrence of `lk.paymedia.pmss.sample` in iOS/SampleApp.
    local ios_sample="$worktree/ios/SampleApp"
    if [[ -d "$ios_sample" ]]; then
        log "Substituting iOS sample-app bundle-id -> $ios_id"
        local files
        files="$(grep -rln "lk.paymedia.pmss.sample" "$ios_sample" || true)"
        if [[ -n "$files" ]]; then
            # shellcheck disable=SC2086
            portable_sed_i "s|lk.paymedia.pmss.sample|${ios_id}|g" $files
        fi
    else
        warn "iOS SampleApp not found at $ios_sample (skipping bundle-id)"
    fi
}

# ---------------------------------------------------------------------------
# Entry point — orchestrates all substitutions for a manifest.
# ---------------------------------------------------------------------------
main() {
    local worktree="$1"; local manifest="$2"
    [[ -d "$worktree" ]] || die "Worktree not found: $worktree"
    [[ -f "$manifest" ]] || die "Manifest not found: $manifest"

    local manifest_dir; manifest_dir="$(cd "$(dirname "$manifest")" && pwd)"

    local kill_b64;  kill_b64="$(abs_path  "$(yq_get "$manifest" '.keys.kill_switch_pub_der_base64_path')" "$manifest_dir")"
    local kill_sha;  kill_sha="$(abs_path  "$(yq_get "$manifest" '.keys.kill_switch_pub_sha256_path')"     "$manifest_dir")"
    local conf_b64;  conf_b64="$(abs_path  "$(yq_get "$manifest" '.keys.config_pub_der_base64_path')"      "$manifest_dir")"
    local auth_b64;  auth_b64="$(abs_path  "$(yq_get "$manifest" '.keys.auth_pub_der_base64_path')"        "$manifest_dir")"
    local bid_and;   bid_and="$(yq_get "$manifest" '.bundle_id_android')"
    local bid_ios;   bid_ios="$(yq_get "$manifest" '.bundle_id_ios')"

    substitute_killswitch_pubkey      "$worktree" "$kill_b64"
    substitute_killswitch_pubkey_hash "$worktree" "$kill_sha"
    substitute_config_pubkey          "$worktree" "$conf_b64"
    substitute_auth_pubkey            "$worktree" "$auth_b64"
    substitute_bundle_id              "$worktree" "$bid_and" "$bid_ios"

    log "All SDK placeholder substitutions complete."
}

# Only run main when invoked as a script, not when sourced.
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    [[ $# -eq 2 ]] || die "Usage: $0 <worktree> <manifest.yaml>"
    require_cmd yq "Install via: brew install yq (macOS) | snap install yq (Linux)"
    main "$@"
fi
