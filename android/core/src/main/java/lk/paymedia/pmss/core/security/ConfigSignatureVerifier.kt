/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.security

import android.util.Base64
import lk.paymedia.pmss.core.util.PMSSLogger
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/**
 * Verifies ECDSA-P256 signatures over policy / config payloads received
 * from the PayMedia config service (F3).
 *
 * ## Why asymmetric crypto
 *
 * The previous scheme verified payloads against a device-local HMAC key
 * held in AndroidKeystore. Because the backend had no way to know that
 * key, production SDKs either rejected every signed config (fail-closed
 * into the cached / default policy) or — in non-prod builds — silently
 * skipped verification. A rooted attacker who extracted the software
 * keystore HMAC key could forge policies with full trust. An ECDSA
 * P-256 keypair removes that symmetry: only the backend holds the
 * private key, the SDK ships with the matching public key embedded in
 * source, and tampering with either the payload or the public-key
 * constant is immediately detectable at verify-time.
 *
 * ## Per-tenant substitution
 *
 * [EMBEDDED_PUBLIC_KEY_BASE64] is a placeholder at check-in time. The
 * per-tenant SDK build pipeline is expected to replace the constant
 * with the Base64(DER X.509) public key fetched from
 * `/api/v1/admin/config-signing/public-key` on that tenant's config
 * service. When the placeholder is still present, every verification
 * fails fast (see [verify]) — this is intentional: a mis-provisioned
 * SDK must never fall through to an "unsigned" path.
 */
internal object ConfigSignatureVerifier {

    private const val TAG = "ConfigSigVerifier"

    /**
     * Placeholder: replace with `configSigningService.getPublicKeyDerBase64()`
     * at per-tenant SDK build time (same pattern as
     * [lk.paymedia.pmss.core.killswitch.KillSwitchVerifier]'s embedded
     * public key). Shipping a build with the placeholder still present is
     * a hard failure mode — [verify] returns `false` for every payload.
     */
    private const val EMBEDDED_PUBLIC_KEY_BASE64 = "REPLACE_WITH_ACTUAL_CONFIG_PUBLIC_KEY"

    private const val PLACEHOLDER = "REPLACE_WITH_ACTUAL_CONFIG_PUBLIC_KEY"

    /**
     * Verifies the ECDSA-P256 signature of a config payload.
     *
     * @param payload UTF-8 body bytes exactly as returned by the backend.
     * @param signatureBase64 `X-PMSS-Signature` header value (Base64 DER).
     * @return `true` iff the signature was produced over [payload] by the
     *   holder of the private key matching the embedded public key, and
     *   the embedded public key is not still the placeholder.
     */
    fun verify(payload: ByteArray, signatureBase64: String): Boolean {
        if (EMBEDDED_PUBLIC_KEY_BASE64 == PLACEHOLDER) {
            PMSSLogger.e(
                TAG,
                "Config-signing public key not configured in this SDK build — " +
                    "rejecting all config payloads. The per-tenant build pipeline " +
                    "must substitute EMBEDDED_PUBLIC_KEY_BASE64."
            )
            return false
        }

        return try {
            val publicKeyBytes = Base64.decode(EMBEDDED_PUBLIC_KEY_BASE64, Base64.NO_WRAP)
            val keyFactory = KeyFactory.getInstance("EC")
            val publicKey = keyFactory.generatePublic(X509EncodedKeySpec(publicKeyBytes))

            val sig = Signature.getInstance("SHA256withECDSA")
            sig.initVerify(publicKey)
            sig.update(payload)
            sig.verify(Base64.decode(signatureBase64, Base64.NO_WRAP))
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Config signature verification error", e)
            false
        }
    }
}
