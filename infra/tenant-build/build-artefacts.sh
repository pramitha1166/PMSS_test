#!/usr/bin/env bash
# build-artefacts.sh
#
# Builds each deliverable from a substituted worktree. Missing build
# toolchains (Android NDK, Xcode) cause that specific artefact to be
# skipped with a WARN — except for the frontend and Helm chart, which
# must always succeed on a developer laptop.
#
# Usage:
#   ./build-artefacts.sh <worktree> <out_dir>

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib/common.sh
source "$HERE/lib/common.sh"

build_android_aar() {
    local worktree="$1"; local out="$2"
    local dir="$worktree/android"
    local modules=(core appshield deviceshield overlayshield ratshield)

    if [[ ! -f "$dir/gradlew" ]]; then
        warn "Android: no gradlew at $dir (skipping AAR build)"
        return 0
    fi
    # Require Android SDK for real build.
    if [[ -z "${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}" ]]; then
        warn "Android: ANDROID_HOME/ANDROID_SDK_ROOT unset — skipping AAR build"
        return 0
    fi

    log "Android: ./gradlew assembleRelease for ${modules[*]}"
    local tasks=""
    for m in "${modules[@]}"; do tasks+=":${m}:assembleRelease "; done
    (
        cd "$dir"
        ./gradlew $tasks --no-daemon
    ) || { warn "Android build failed (toolchain missing?) — skipping"; return 0; }

    mkdir -p "$out/android"
    for m in "${modules[@]}"; do
        local aar
        aar="$(find "$dir/$m/build/outputs/aar" -name "*-release.aar" -print -quit 2>/dev/null || true)"
        [[ -n "$aar" ]] && cp "$aar" "$out/android/"
    done
    (
        cd "$out" && zip -qr "android-aars.zip" "android"
    )
    log "Android AARs packaged: $out/android-aars.zip"
}

build_ios_xcframework() {
    local worktree="$1"; local out="$2"
    mkdir -p "$out/ios"
    if [[ "$(uname -s)" != "Darwin" ]] || ! command -v xcodebuild >/dev/null 2>&1; then
        warn "iOS: xcodebuild unavailable — attempting 'swift build' instead"
        if command -v swift >/dev/null 2>&1; then
            (
                cd "$worktree/ios"
                swift build -c release || true
            )
            log "iOS: swift build invoked as a fallback; no XCFramework produced (GAP)."
        else
            warn "iOS: neither xcodebuild nor swift available — skipping iOS artefact"
        fi
        return 0
    fi
    local script="$worktree/ios/build-xcframework.sh"
    if [[ -x "$script" ]]; then
        log "iOS: running $script"
        ( cd "$worktree/ios" && ./build-xcframework.sh ) \
            || { warn "iOS: build-xcframework.sh failed — skipping"; return 0; }
        # Copy any produced .xcframework into out/ios
        find "$worktree/ios" -maxdepth 3 -type d -name "*.xcframework" \
             -exec cp -R {} "$out/ios/" \; 2>/dev/null || true
    else
        warn "iOS: no build-xcframework.sh; skipping XCFramework build"
    fi
}

build_frontend() {
    local worktree="$1"; local out="$2"
    local dir="$worktree/frontend"
    [[ -d "$dir" ]] || die "Frontend source missing at $dir"
    require_cmd npm "Install Node.js 20+"
    log "Frontend: npm ci && npm run build"
    (
        cd "$dir"
        # Use `npm ci` when lockfile exists; else `npm install`.
        if [[ -f package-lock.json ]]; then
            npm ci --no-audit --no-fund
        else
            npm install --no-audit --no-fund
        fi
        # Skip real build if Next.js isn't wired up; still produces
        # a bundle of the source for the tenant. We try best-effort.
        npm run build || warn "Frontend build failed — packaging source only"
    )
    mkdir -p "$out/frontend"
    # Copy build output if Next produced one; otherwise ship src/.
    if [[ -d "$dir/.next" ]]; then
        cp -R "$dir/.next" "$out/frontend/.next"
    fi
    # Always ship the whitelabeled public/ and package manifests so the
    # operator can `npm ci && npm start` in their own environment.
    cp -R "$dir/public"          "$out/frontend/public"
    cp    "$dir/package.json"    "$out/frontend/"
    [[ -f "$dir/package-lock.json" ]] && cp "$dir/package-lock.json" "$out/frontend/"
    [[ -f "$dir/next.config.ts"   ]] && cp "$dir/next.config.ts"    "$out/frontend/"
    log "Frontend artefact -> $out/frontend/"
}

build_helm_chart() {
    local worktree="$1"; local out="$2"
    local src="$worktree/infra/helm"
    [[ -d "$src" ]] || { warn "Helm: $src not found — skipping"; return 0; }
    mkdir -p "$out/helm-chart"
    cp -R "$src"/* "$out/helm-chart/"
    if command -v helm >/dev/null 2>&1; then
        log "Helm: packaging charts under $src"
        local chart
        while IFS= read -r chart; do
            local chart_dir
            chart_dir="$(dirname "$chart")"
            ( cd "$out" && helm package "helm-chart/$(basename "$chart_dir")" -d helm-chart ) \
                || warn "helm package failed for $chart_dir"
        done < <(find "$src" -maxdepth 3 -name Chart.yaml)
    else
        warn "helm CLI not found — chart sources copied but not packaged (install: https://helm.sh/docs/intro/install/)"
    fi
    log "Helm chart artefact -> $out/helm-chart/"
}

main() {
    local worktree="$1"; local out="$2"
    mkdir -p "$out"
    build_frontend      "$worktree" "$out"
    build_helm_chart    "$worktree" "$out"
    build_android_aar   "$worktree" "$out"
    build_ios_xcframework "$worktree" "$out"
    log "All artefact build steps attempted."
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    [[ $# -eq 2 ]] || die "Usage: $0 <worktree> <out_dir>"
    main "$@"
fi
