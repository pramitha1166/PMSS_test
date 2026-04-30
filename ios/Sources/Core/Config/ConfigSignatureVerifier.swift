// PMSS - PayMedia Mobile Security Suite
// ConfigSignatureVerifier.swift - ECDSA-P256 verification of policy config payloads (F3)
// Copyright (c) 2025 PayMedia. All rights reserved.
//
// Ports Android `lk.paymedia.pmss.core.security.ConfigSignatureVerifier` to iOS.
//
// The backend signs each /config response with an offline ECDSA-P256 key
// (K-CONFIG). The SDK embeds the matching public key at per-tenant build
// time. The previous HMAC scheme used a device-local symmetric key that
// the backend could not know, so it was either a no-op (fail-open) or a
// blanket fail-closed. With an asymmetric scheme only the backend holds
// the private key; a rooted attacker who dumps the Keychain still cannot
// forge a config.

import Foundation
import CryptoKit

/// Verifies ECDSA-P256 signatures over policy / config payloads (F3).
internal enum ConfigSignatureVerifier {

    /// Placeholder: replace at per-tenant SDK build time with the
    /// Base64(DER X.509) public key fetched from the tenant's
    /// `/api/v1/admin/config-signing/public-key` endpoint. Shipping a
    /// build with the placeholder still present is a hard failure mode
    /// — ``verify(payload:signatureBase64:)`` returns `false` for every
    /// payload.
    internal static let embeddedPublicKeyBase64 = "REPLACE_WITH_ACTUAL_CONFIG_PUBLIC_KEY"

    private static let placeholder = "REPLACE_WITH_ACTUAL_CONFIG_PUBLIC_KEY"

    /// Verifies the ECDSA-P256 signature of a config payload.
    ///
    /// - Parameters:
    ///   - payload: UTF-8 body bytes exactly as returned by the backend.
    ///   - signatureBase64: `X-PMSS-Signature` header value (Base64 DER).
    /// - Returns: `true` iff the signature was produced over `payload` by the
    ///   holder of the private key matching the embedded public key, and
    ///   the embedded public key is not still the placeholder.
    static func verify(payload: Data, signatureBase64: String) -> Bool {
        guard embeddedPublicKeyBase64 != placeholder else {
            PMSSLogger.shared.error(
                "Config-signing public key not configured in this SDK build — "
                + "rejecting all config payloads. The per-tenant build pipeline "
                + "must substitute embeddedPublicKeyBase64.",
                module: "ConfigSigVerifier"
            )
            return false
        }

        guard let pubKeyData = Data(base64Encoded: embeddedPublicKeyBase64),
              let sigData = Data(base64Encoded: signatureBase64) else {
            PMSSLogger.shared.warning(
                "Config signature: could not Base64-decode key or signature",
                module: "ConfigSigVerifier"
            )
            return false
        }

        do {
            let publicKey = try P256.Signing.PublicKey(derRepresentation: pubKeyData)
            let signature = try P256.Signing.ECDSASignature(derRepresentation: sigData)
            return publicKey.isValidSignature(signature, for: payload)
        } catch {
            PMSSLogger.shared.error(
                "Config signature verification error: \(error)",
                module: "ConfigSigVerifier"
            )
            return false
        }
    }
}
