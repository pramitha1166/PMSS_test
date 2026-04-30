/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core

import android.util.Base64
import com.squareup.moshi.Moshi
import lk.paymedia.pmss.core.models.ThreatEvent
import lk.paymedia.pmss.core.util.PMSSLogger
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/**
 * Configuration for the PMSS SDK.
 *
 * Built using a DSL-style builder pattern via [PMSS.init]:
 *
 * ```kotlin
 * PMSS.init(context) {
 *     appId = "com.example.mybank"
 *     apiKey = "pmss_live_abc123..."
 *     configUrl = "https://config.paymedia.lk/v1"
 *     environment = PMSSConfig.Environment.PRODUCTION
 *     modules = setOf(
 *         PMSSModuleType.APPSHIELD,
 *         PMSSModuleType.OVERLAYSHIELD,
 *         PMSSModuleType.DEVICESHIELD
 *     )
 *     onThreat = { event ->
 *         // Handle threat event
 *     }
 * }
 * ```
 *
 * @property appId Unique application identifier assigned by PayMedia.
 * @property apiKey API key for authenticating with PayMedia backend services.
 * @property configUrl Base URL for the PayMedia configuration service.
 * @property modules Set of module types to activate during initialization.
 * @property environment Deployment environment (affects logging and endpoints).
 * @property onThreat Callback invoked on the main thread when a threat is detected.
 */
data class PMSSConfig(
    var appId: String = "",
    var apiKey: String = "",
    var configUrl: String = DEFAULT_CONFIG_URL,
    var modules: Set<PMSSModuleType> = emptySet(),
    var environment: Environment = Environment.PRODUCTION,
    var onThreat: ((ThreatEvent) -> Unit)? = null,

    /**
     * JWT activation token issued by the PayMedia console.
     *
     * When set, the token's payload is decoded to populate [appId], [configUrl],
     * [modules], and [environment] automatically. This removes the need to
     * configure those fields manually.
     *
     * The token is **not** cryptographically verified on-device — the backend
     * validates the signature on first contact. The SDK only decodes the
     * payload to extract configuration claims.
     *
     * Setting this field takes precedence over manually-set values for
     * [appId], [configUrl], and [modules].
     */
    var activationToken: String? = null
) {

    /**
     * Deployment environments supported by the SDK.
     *
     * The environment controls endpoint selection, logging verbosity,
     * and whether debug features are available.
     */
    enum class Environment {

        /** Production environment. Minimal logging, production endpoints. */
        PRODUCTION,

        /** Staging environment. Moderate logging, staging endpoints. */
        STAGING,

        /** Development environment. Verbose logging, local/dev endpoints. */
        DEV
    }

    /**
     * When `true`, the SDK operates entirely without a backend.
     *
     * - [apiKey] and [configUrl] are not required.
     * - Policy configuration uses embedded defaults (no network fetch).
     * - Threat events are signed and queued locally but never sent.
     * - The [onThreat] callback is still invoked for every detected threat.
     *
     * This field is frozen at the end of [PMSS.init]. Any attempt to
     * mutate it after initialization is rejected: the backing field
     * retains its init-time value, a WARN log entry is emitted, and a
     * [ThreatEvent] with [lk.paymedia.pmss.core.models.ThreatClass.CONFIG_TAMPERING]
     * is reported via the configured tampering reporter.
     */
    var offlineMode: Boolean = false
        set(value) {
            if (frozen) {
                PMSSLogger.w(
                    TAG,
                    "Rejected post-init mutation of PMSSConfig.offlineMode " +
                        "(attempted value=$value, retained=$field). This may indicate " +
                        "in-process tampering via reflection or a misbehaving integrator."
                )
                try {
                    tamperingReporter?.invoke("offlineMode")
                } catch (e: Exception) {
                    PMSSLogger.e(TAG, "tamperingReporter threw", e)
                }
                return
            }
            field = value
        }

    /**
     * When `true`, the public-config DSL-mutable fields that the SDK
     * relies on at runtime become immutable. The PMSS entry point sets
     * this at the end of `PMSS.init()`; tests that exercise the raw
     * [PMSSConfig] may flip it directly.
     */
    @Volatile
    internal var frozen: Boolean = false

    /**
     * Callback invoked when a post-freeze mutation attempt is rejected.
     * PMSS installs this during `init` to emit a [ThreatEvent]. Kept as
     * a lambda to avoid coupling PMSSConfig to the event subsystem.
     *
     * Parameter: the name of the field whose mutation was rejected.
     */
    internal var tamperingReporter: ((String) -> Unit)? = null

    /** Organisation ID extracted from the activation token. */
    var orgId: String = ""
        internal set

    /** Organisation slug extracted from the activation token. */
    var orgSlug: String = ""
        internal set

    /** Monthly Active Devices quota extracted from the activation token. */
    var madQuota: Long = 0
        internal set

    /**
     * Decodes the [activationToken] JWT payload and populates configuration
     * fields from the `pmss` claim.
     *
     * The JWT is split on `.` and only the middle (payload) segment is
     * Base64url-decoded and parsed as JSON. No signature verification is
     * performed — the backend validates the token on first contact.
     *
     * @throws IllegalStateException if the token format is invalid or the
     *     required `pmss` claim is missing.
     */
    internal fun parseActivationToken() {
        val token = requireNotNull(activationToken) {
            "activationToken must be set before calling parseActivationToken()"
        }

        val parts = token.split(".")
        check(parts.size == 3) {
            "Invalid activation token: expected 3 dot-separated parts, got ${parts.size}"
        }

        // --- F4: verify JWT signature BEFORE trusting any claim ---
        // TODO(F4-bis): rotate to device-bound attestation credential after first server contact
        if (EMBEDDED_AUTH_PUBLIC_KEY_BASE64 == "REPLACE_WITH_ACTUAL_AUTH_PUBLIC_KEY") {
            PMSSLogger.e(
                TAG,
                "Activation public key not configured (build-time placeholder). " +
                    "Refusing to accept unverified activation token."
            )
            throw IllegalStateException(
                "Invalid activation token: embedded auth public key not configured"
            )
        }

        val moshi = Moshi.Builder().build()
        val mapAdapter = moshi.adapter<Map<String, Any>>(Map::class.java)

        // 1) Parse header, check alg = RS256
        val headerJson = try {
            val decoded = Base64.decode(parts[0], Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
            String(decoded, Charsets.UTF_8)
        } catch (e: Exception) {
            throw IllegalStateException("Invalid activation token: unable to Base64-decode header", e)
        }
        val header = try {
            mapAdapter.fromJson(headerJson)
        } catch (e: Exception) {
            throw IllegalStateException("Invalid activation token: header is not valid JSON", e)
        } ?: throw IllegalStateException("Invalid activation token: header decoded to null")

        val alg = header["alg"]?.toString()
            ?: throw IllegalStateException("Invalid activation token: missing 'alg' header")
        if (alg != "RS256") {
            throw IllegalStateException(
                "Invalid activation token: unsupported alg='$alg' (only RS256 accepted)"
            )
        }

        // 2) Verify signature over signingInput = header + "." + payload
        val signingInput = (parts[0] + "." + parts[1]).toByteArray(Charsets.UTF_8)
        val signatureBytes = try {
            Base64.decode(parts[2], Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        } catch (e: Exception) {
            throw IllegalStateException("Invalid activation token: unable to Base64-decode signature", e)
        }

        val verified = try {
            val pubKeyBytes = Base64.decode(EMBEDDED_AUTH_PUBLIC_KEY_BASE64, Base64.DEFAULT)
            val keyFactory = KeyFactory.getInstance("RSA")
            val publicKey = keyFactory.generatePublic(X509EncodedKeySpec(pubKeyBytes))
            val sig = Signature.getInstance("SHA256withRSA")
            sig.initVerify(publicKey)
            sig.update(signingInput)
            sig.verify(signatureBytes)
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Activation token signature verification error", e)
            false
        }

        if (!verified) {
            throw IllegalStateException("Invalid activation token: signature verification failed")
        }

        // 3) Decode payload (now safe — signature verified)
        val payloadJson = try {
            val decoded = Base64.decode(parts[1], Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
            String(decoded, Charsets.UTF_8)
        } catch (e: Exception) {
            throw IllegalStateException("Invalid activation token: unable to Base64-decode payload", e)
        }

        val payload = try {
            mapAdapter.fromJson(payloadJson)
        } catch (e: Exception) {
            throw IllegalStateException("Invalid activation token: payload is not valid JSON", e)
        }

        requireNotNull(payload) {
            "Invalid activation token: payload decoded to null"
        }

        // 4) Verify issuer
        val iss = payload["iss"]?.toString()
        if (iss != EXPECTED_ISSUER) {
            throw IllegalStateException(
                "Invalid activation token: unexpected issuer '$iss' (expected '$EXPECTED_ISSUER')"
            )
        }

        // 5) Verify expiry
        val expNumber = payload["exp"] as? Number
            ?: throw IllegalStateException("Invalid activation token: missing or non-numeric 'exp' claim")
        val expEpochSec = expNumber.toLong()
        val nowEpochSec = System.currentTimeMillis() / 1000L
        if (expEpochSec < nowEpochSec) {
            throw IllegalStateException(
                "Invalid activation token: expired (exp=$expEpochSec, now=$nowEpochSec)"
            )
        }

        @Suppress("UNCHECKED_CAST")
        val pmss = (payload["pmss"] as? Map<String, Any>)
            ?: throw IllegalStateException(
                "Invalid activation token: missing required 'pmss' claim"
            )

        // Extract required fields
        orgId = pmss["org_id"]?.toString()
            ?: throw IllegalStateException("Activation token missing 'pmss.org_id'")
        orgSlug = pmss["org_slug"]?.toString()
            ?: throw IllegalStateException("Activation token missing 'pmss.org_slug'")
        appId = pmss["app_id"]?.toString()
            ?: throw IllegalStateException("Activation token missing 'pmss.app_id'")

        // Environment (parsed before config_url so allow-list can be env-gated)
        pmss["environment"]?.toString()?.let { env ->
            environment = when (env.lowercase()) {
                "production", "prod" -> Environment.PRODUCTION
                "staging" -> Environment.STAGING
                "dev", "development", "sandbox" -> Environment.DEV
                else -> Environment.PRODUCTION
            }
        }

        // Config URL — must pass allow-list
        pmss["config_url"]?.toString()?.let { candidate ->
            if (!isConfigUrlAllowed(candidate, environment)) {
                throw IllegalStateException(
                    "Activation token configUrl not in allow-list: $candidate"
                )
            }
            configUrl = candidate
        }

        // Modules list
        @Suppress("UNCHECKED_CAST")
        val modulesList = pmss["modules"] as? List<String>
        if (!modulesList.isNullOrEmpty()) {
            val moduleTypeMap = PMSSModuleType.entries.associateBy { it.name.lowercase() }
            modules = modulesList.mapNotNull { name ->
                moduleTypeMap[name.lowercase()]
            }.toSet()
        }

        // MAD quota
        (pmss["mad_quota"] as? Number)?.let { madQuota = it.toLong() }

        // The activation token itself is the authentication credential for
        // SDK-to-backend calls. Use it as the apiKey if none was set explicitly.
        if (apiKey.isBlank()) {
            apiKey = token
        }

        PMSSLogger.d(TAG, "Activation token parsed: org=$orgSlug, app=$appId, env=$environment, modules=$modules")
    }

    /**
     * Validates that all required configuration fields are set.
     *
     * @throws IllegalStateException if required fields are missing or invalid.
     */
    internal fun validate() {
        check(appId.isNotBlank()) {
            "PMSSConfig.appId must be set. Obtain your app ID from the PayMedia dashboard."
        }
        if (!offlineMode) {
            check(apiKey.isNotBlank()) {
                "PMSSConfig.apiKey must be set. Obtain your API key from the PayMedia dashboard."
            }
            check(configUrl.isNotBlank()) {
                "PMSSConfig.configUrl must be set."
            }
        }
        check(modules.isNotEmpty()) {
            "PMSSConfig.modules must contain at least one module type."
        }
    }

    companion object {
        private const val TAG = "PMSSConfig"

        /** Default configuration service URL. */
        const val DEFAULT_CONFIG_URL = "https://config.paymedia.lk/v1"

        /**
         * PayMedia K-AUTH public key (RSA 2048, X.509 SPKI, Base64).
         *
         * Substituted at build time by the per-tenant pipeline (same pattern as
         * [lk.paymedia.pmss.core.killswitch.KillSwitchVerifier.EMBEDDED_PUBLIC_KEY_BASE64]).
         * If left as the placeholder, [parseActivationToken] logs ERROR and fails
         * init — the SDK will not silently accept unverified tokens.
         *
         * Counterpart: `backend/console-api/.../TokenService.java` (RS256 issuer).
         */
        internal var EMBEDDED_AUTH_PUBLIC_KEY_BASE64: String = "REPLACE_WITH_ACTUAL_AUTH_PUBLIC_KEY"

        /** Expected JWT issuer — matches TokenService.ISSUER on the backend. */
        internal const val EXPECTED_ISSUER: String = "pmss.paymedia.lk"

        /**
         * Allow-list of configUrl glob patterns. A pattern with a leading
         * wildcard subdomain (see implementation) matches any subdomain suffix;
         * a literal scheme+host prefix requires an exact host suffix.
         *
         * For white-label on-prem deployments, the per-tenant build pipeline
         * should substitute this list (same mechanism as the public key).
         */
        internal var ALLOWED_CONFIG_URL_PATTERNS: List<String> = listOf(
            "https://*.paymedia.lk"
        )

        /**
         * When true, additional insecure URLs (plain http, raw IP hosts like
         * `http://98.92.67.177`) are accepted for DEV/STAGING testing. Defaults
         * to false in PROD; ignored outside DEV/STAGING.
         */
        internal var ALLOW_INSECURE_CONFIG_URL: Boolean = false

        internal fun isConfigUrlAllowed(url: String, env: Environment): Boolean {
            // Primary allow-list — always checked first.
            for (pattern in ALLOWED_CONFIG_URL_PATTERNS) {
                if (matchesPattern(url, pattern)) return true
            }
            // DEV/STAGING insecure bypass
            if (ALLOW_INSECURE_CONFIG_URL &&
                (env == Environment.DEV || env == Environment.STAGING)
            ) {
                if (url.startsWith("http://") || url.startsWith("https://")) {
                    return true
                }
            }
            return false
        }

        /**
         * Simple glob matcher. Only the wildcard-subdomain form is supported
         * (a pattern whose prefix is scheme plus a single asterisk-dot label);
         * it matches any host ending in the suffix after that label, e.g. a
         * pattern for paymedia.lk matches config.paymedia.lk and sub.paymedia.lk
         * paths. Literal patterns require an exact prefix match on scheme+host.
         */
        private fun matchesPattern(url: String, pattern: String): Boolean {
            val wildcardPrefix = "https://*."
            if (pattern.startsWith(wildcardPrefix)) {
                val suffix = pattern.substring(wildcardPrefix.length) // e.g. "paymedia.lk"
                // Require scheme + at least one subdomain label, and host must end with ".$suffix"
                if (!url.startsWith("https://")) return false
                val afterScheme = url.substring("https://".length)
                val hostEnd = afterScheme.indexOfAny(charArrayOf('/', '?', '#'))
                val host = if (hostEnd < 0) afterScheme else afterScheme.substring(0, hostEnd)
                return host.endsWith(".$suffix") && host.length > suffix.length + 1
            }
            // Exact prefix match
            if (url == pattern) return true
            if (url.startsWith("$pattern/")) return true
            return false
        }
    }
}
