#!/usr/bin/env bash
# substitute-branding.sh
#
# Applies tenant branding to the frontend admin console inside a worktree.
# Invoked by build-tenant-sdk.sh; standalone-testable:
#
#   ./substitute-branding.sh <worktree> <manifest.yaml>

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib/common.sh
source "$HERE/lib/common.sh"

apply_branding() {
    local worktree="$1"; local manifest="$2"
    local manifest_dir; manifest_dir="$(cd "$(dirname "$manifest")" && pwd)"

    local tenant_id;    tenant_id="$(yq_get "$manifest" '.tenant_id')"
    local display_name; display_name="$(yq_get "$manifest" '.display_name')"
    local primary;      primary="$(yq_get "$manifest" '.primary_color')"
    local logo_path;    logo_path="$(yq_get "$manifest" '.logo_path')"
    local hostname;     hostname="$(yq_get "$manifest" '.internal_hostname')"

    local pub="$worktree/frontend/public"
    local app="$worktree/frontend/src/app"
    [[ -d "$pub" && -d "$app" ]] || die "Frontend worktree not found"

    # ---- Logo ----
    if [[ -n "$logo_path" ]]; then
        local src; src="$(abs_path "$logo_path" "$manifest_dir")"
        if [[ -f "$src" ]]; then
            local ext="${src##*.}"
            case "$ext" in
                png|PNG) cp "$src" "$pub/logo.png" ;;
                svg|SVG) cp "$src" "$pub/logo.svg" ;;
                *)       warn "Logo extension '$ext' not handled; copying as logo.${ext}"
                         cp "$src" "$pub/logo.${ext}" ;;
            esac
            log "Copied tenant logo -> frontend/public/"
        else
            warn "logo_path '$src' not found — keeping checked-in frontend logos"
        fi
    fi

    # ---- Title / display name in layout.tsx ----
    local layout="$app/layout.tsx"
    if [[ -f "$layout" && -n "$display_name" ]]; then
        log "Substituting console title -> $display_name"
        portable_sed_i \
            "s|title: \"PMSS Admin Console\"|title: \"${display_name} Security Console\"|" \
            "$layout"
        portable_sed_i \
            "s|PayMedia Mobile Security Suite - Admin Dashboard|${display_name} Mobile Security - Admin Dashboard|" \
            "$layout"
    fi

    # ---- Primary colour (Tailwind v4: defined as CSS vars in globals.css) ----
    # The frontend uses Tailwind v4 with CSS variables in src/app/globals.css
    # (no tailwind.config.ts — that's v3 syntax). We override --primary.
    local css="$app/globals.css"
    if [[ -f "$css" && -n "$primary" ]]; then
        log "Substituting --primary CSS variable -> $primary"
        # Append (don't try to edit OKLCH in-place) a tenant override block.
        # Idempotent: remove any previous block first.
        python3 - "$css" "$primary" "$tenant_id" <<'PY'
import pathlib, re, sys
css_path, primary, tenant_id = sys.argv[1], sys.argv[2], sys.argv[3]
text = pathlib.Path(css_path).read_text()
marker = "/* TENANT-BRANDING-OVERRIDE"
text = re.sub(r"\n?"+re.escape(marker)+r".*?/\* /TENANT-BRANDING-OVERRIDE \*/\n?",
              "\n", text, flags=re.DOTALL)
override = (
    f"\n{marker} tenant={tenant_id} */\n"
    f":root {{\n"
    f"    --primary: {primary};\n"
    f"}}\n"
    f".dark {{\n"
    f"    --primary: {primary};\n"
    f"}}\n"
    f"/* /TENANT-BRANDING-OVERRIDE */\n"
)
pathlib.Path(css_path).write_text(text.rstrip() + "\n" + override)
PY
    fi

    # ---- Hostname substitution (optional full white-label) ----
    if [[ -n "$hostname" ]]; then
        log "Substituting pmss.paymedia.lk -> $hostname in frontend/ and infra/helm/"
        # Only touch text-like files to avoid corrupting binaries.
        local files
        files="$(grep -rln --include='*.ts' --include='*.tsx' --include='*.js' \
                           --include='*.json' --include='*.yaml' --include='*.yml' \
                           --include='*.md' --include='*.env*' \
                           'pmss\.paymedia\.lk' "$worktree/frontend" "$worktree/infra/helm" \
                 2>/dev/null || true)"
        if [[ -n "$files" ]]; then
            # shellcheck disable=SC2086
            portable_sed_i "s|pmss\\.paymedia\\.lk|${hostname}|g" $files
        else
            log "  No pmss.paymedia.lk references found."
        fi
    fi

    log "Branding substitution complete."
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    [[ $# -eq 2 ]] || die "Usage: $0 <worktree> <manifest.yaml>"
    require_cmd yq
    apply_branding "$@"
fi
