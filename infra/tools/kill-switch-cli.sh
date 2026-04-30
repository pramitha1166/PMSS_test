#!/usr/bin/env bash
# ============================================================
# PMSS Kill Switch CLI Tool
# ============================================================
# Generates ECDSA-P256 key pairs and signs kill switch payloads.
#
# This tool runs OFFLINE on an air-gapped machine or developer
# workstation. The private key NEVER touches any server.
#
# Usage:
#   ./kill-switch-cli.sh generate-keys
#   ./kill-switch-cli.sh sign --app-id <id> --versions "<range>" --reason "<text>" --ttl <hours>h --key <private.pem>
#   ./kill-switch-cli.sh verify --payload <file.json> --pubkey <public.pem>
# ============================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

# ── generate-keys ─────────────────────────────────────────────
generate_keys() {
    echo -e "${YELLOW}Generating ECDSA P-256 key pair...${NC}"

    # Generate private key
    openssl ecparam -genkey -name prime256v1 -noout -out kill-switch-private.pem 2>/dev/null
    echo -e "${GREEN}Private key: kill-switch-private.pem${NC}"

    # Extract public key (PEM)
    openssl ec -in kill-switch-private.pem -pubout -out kill-switch-public.pem 2>/dev/null
    echo -e "${GREEN}Public key (PEM): kill-switch-public.pem${NC}"

    # Convert public key to DER and base64 (for embedding in SDK)
    openssl ec -in kill-switch-private.pem -pubout -outform DER 2>/dev/null | base64 > kill-switch-public.der.b64
    echo -e "${GREEN}Public key (Base64 DER): kill-switch-public.der.b64${NC}"

    echo ""
    echo -e "${YELLOW}SDK Integration:${NC}"
    echo "Copy the contents of kill-switch-public.der.b64 into:"
    echo "  iOS:     KillSwitchPayload.swift → embeddedPublicKeyBase64"
    echo "  Android: KillSwitchVerifier.kt   → EMBEDDED_PUBLIC_KEY_BASE64"
    echo ""
    echo -e "${RED}IMPORTANT: Store kill-switch-private.pem in a secure location.${NC}"
    echo -e "${RED}           It must NEVER be uploaded to any server.${NC}"
}

# ── sign ──────────────────────────────────────────────────────
sign_payload() {
    local app_id=""
    local versions=""
    local reason=""
    local ttl_hours=""
    local key_file=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --app-id)    app_id="$2"; shift 2 ;;
            --versions)  versions="$2"; shift 2 ;;
            --reason)    reason="$2"; shift 2 ;;
            --ttl)       ttl_hours="${2%h}"; shift 2 ;;
            --key)       key_file="$2"; shift 2 ;;
            *)           echo "Unknown option: $1"; exit 1 ;;
        esac
    done

    # Validate required args
    if [[ -z "$app_id" || -z "$versions" || -z "$reason" || -z "$ttl_hours" || -z "$key_file" ]]; then
        echo "Usage: $0 sign --app-id <id> --versions \"<range>\" --reason \"<text>\" --ttl <hours>h --key <private.pem>"
        exit 1
    fi

    if [[ ! -f "$key_file" ]]; then
        echo -e "${RED}Private key file not found: $key_file${NC}"
        exit 1
    fi

    # Validate TTL (max 72 hours)
    if [[ "$ttl_hours" -gt 72 ]]; then
        echo -e "${RED}TTL cannot exceed 72 hours (got ${ttl_hours}h)${NC}"
        exit 1
    fi

    # Compute timestamps
    local issued_at
    local expires_at
    issued_at=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

    # macOS vs Linux date difference
    if [[ "$(uname)" == "Darwin" ]]; then
        expires_at=$(date -u -v+"${ttl_hours}"H +"%Y-%m-%dT%H:%M:%SZ")
    else
        expires_at=$(date -u -d "+${ttl_hours} hours" +"%Y-%m-%dT%H:%M:%SZ")
    fi

    # Generate nonce
    local nonce
    nonce=$(openssl rand -hex 16)

    # Build the payload JSON (canonical — sorted keys for deterministic signing)
    local payload
    payload=$(cat <<PAYLOAD_EOF
{"action":"disable_enforcement","app_id":"${app_id}","expires_at":"${expires_at}","issued_at":"${issued_at}","nonce":"${nonce}","reason":"${reason}","sdk_versions":"${versions}"}
PAYLOAD_EOF
)

    # Sign with ECDSA-P256
    local signature
    signature=$(echo -n "$payload" | openssl dgst -sha256 -sign "$key_file" | base64 | tr -d '\n')

    # Build the signed output
    local output
    output=$(cat <<OUTPUT_EOF
{
  "payload": $(echo "$payload" | python3 -c "import sys,json; print(json.dumps(sys.stdin.read().strip()))"),
  "signature": "${signature}"
}
OUTPUT_EOF
)

    echo ""
    echo -e "${GREEN}Signed kill switch payload:${NC}"
    echo ""
    echo "$output"
    echo ""
    echo -e "${YELLOW}Details:${NC}"
    echo "  App ID:      $app_id"
    echo "  Versions:    $versions"
    echo "  Reason:      $reason"
    echo "  Issued:      $issued_at"
    echo "  Expires:     $expires_at (${ttl_hours}h)"
    echo "  Nonce:       $nonce"
    echo ""
    echo -e "${YELLOW}Next steps:${NC}"
    echo "1. Copy the JSON output above"
    echo "2. Paste into the PMSS Portal → Kill Switch → Upload"
    echo "3. Or save to a file and POST to /api/v1/admin/kill-switch"
}

# ── verify ────────────────────────────────────────────────────
verify_payload() {
    local payload_file=""
    local pubkey_file=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --payload) payload_file="$2"; shift 2 ;;
            --pubkey)  pubkey_file="$2"; shift 2 ;;
            *)         echo "Unknown option: $1"; exit 1 ;;
        esac
    done

    if [[ -z "$payload_file" || -z "$pubkey_file" ]]; then
        echo "Usage: $0 verify --payload <file.json> --pubkey <public.pem>"
        exit 1
    fi

    # Extract payload and signature from the signed JSON
    local payload
    local signature
    payload=$(python3 -c "import sys,json; d=json.load(open('$payload_file')); print(d['payload'])")
    signature=$(python3 -c "import sys,json; d=json.load(open('$payload_file')); print(d['signature'])")

    # Verify
    local result
    if echo -n "$payload" | openssl dgst -sha256 -verify "$pubkey_file" -signature <(echo "$signature" | base64 -d) 2>/dev/null; then
        echo -e "${GREEN}Signature is VALID${NC}"

        # Parse and display payload
        echo ""
        echo "$payload" | python3 -m json.tool
    else
        echo -e "${RED}Signature is INVALID${NC}"
        exit 1
    fi
}

# ── main ──────────────────────────────────────────────────────
case "${1:-}" in
    generate-keys)
        generate_keys
        ;;
    sign)
        shift
        sign_payload "$@"
        ;;
    verify)
        shift
        verify_payload "$@"
        ;;
    *)
        echo "PMSS Kill Switch CLI Tool"
        echo ""
        echo "Usage:"
        echo "  $0 generate-keys                     Generate ECDSA-P256 key pair"
        echo "  $0 sign --app-id <id> ...            Sign a kill switch payload"
        echo "  $0 verify --payload <f> --pubkey <f>  Verify a signed payload"
        echo ""
        echo "Options for 'sign':"
        echo "  --app-id <id>          Target app ID (e.g., com.bank.app)"
        echo "  --versions \"<range>\"   SDK version range (e.g., \">=1.0.0 <2.0.0\")"
        echo "  --reason \"<text>\"      Human-readable reason"
        echo "  --ttl <hours>h         Time-to-live (max 72h)"
        echo "  --key <private.pem>    Path to ECDSA private key"
        exit 1
        ;;
esac
