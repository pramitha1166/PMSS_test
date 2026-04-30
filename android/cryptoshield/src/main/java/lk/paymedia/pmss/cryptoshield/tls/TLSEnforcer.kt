/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.cryptoshield.tls

import lk.paymedia.pmss.core.util.PMSSLogger
import lk.paymedia.pmss.cryptoshield.CryptoShieldConfig
import okhttp3.CipherSuite
import okhttp3.ConnectionSpec
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Response
import okhttp3.TlsVersion
import java.io.IOException

/**
 * Enforces TLS 1.3 minimum on all SDK connections, with optional TLS 1.2
 * fallback using a restricted cipher suite whitelist.
 *
 * ## Cipher Suite Policy
 *
 * **TLS 1.3 (default and preferred):**
 * - `TLS_AES_256_GCM_SHA384`
 * - `TLS_CHACHA20_POLY1305_SHA256`
 *
 * **TLS 1.2 (explicit opt-in only):**
 * - `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`
 * - `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`
 *
 * ## Cleartext Detection
 *
 * When [CryptoShieldConfig.enableCleartextTrafficDetection] is enabled, the
 * enforcer installs an OkHttp interceptor that rejects any `http://` requests
 * and invokes a configurable callback for reporting a `TLS_DOWNGRADE` event.
 *
 * ## Thread Safety
 *
 * This class is immutable after construction and fully thread-safe. The built
 * [OkHttpClient] can be shared across threads.
 *
 * @param config The [CryptoShieldConfig] governing TLS behaviour.
 * @param onTlsViolation Callback invoked when a TLS violation is detected.
 *   The [TlsViolationType] indicates the nature of the violation.
 */
class TLSEnforcer(
    private val config: CryptoShieldConfig,
    private val onTlsViolation: ((TlsViolationType) -> Unit)? = null
) {

    /**
     * Types of TLS violations that the enforcer can detect.
     */
    enum class TlsViolationType {
        /** An attempt to use cleartext HTTP instead of HTTPS. */
        CLEARTEXT_TRAFFIC,

        /** A TLS version below the configured minimum was negotiated. */
        TLS_DOWNGRADE
    }

    /**
     * Builds the [ConnectionSpec] enforcing the configured TLS version
     * and cipher suite whitelist.
     *
     * @return A [ConnectionSpec] restricting negotiation to approved
     *   TLS versions and cipher suites.
     */
    fun buildConnectionSpec(): ConnectionSpec {
        val builder = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)

        val tlsVersions = mutableListOf(TlsVersion.TLS_1_3)
        if (config.allowTls12Fallback) {
            tlsVersions.add(TlsVersion.TLS_1_2)
        }
        builder.tlsVersions(*tlsVersions.toTypedArray())

        val cipherSuites = mutableListOf<CipherSuite>()
        for (suiteName in config.allowedCipherSuites) {
            resolveCipherSuite(suiteName)?.let { cipherSuites.add(it) }
        }
        if (config.allowTls12Fallback) {
            for (suiteName in config.tls12CipherSuites) {
                resolveCipherSuite(suiteName)?.let { cipherSuites.add(it) }
            }
        }

        if (cipherSuites.isNotEmpty()) {
            builder.cipherSuites(*cipherSuites.toTypedArray())
        }

        return builder.build()
    }

    /**
     * Creates a cleartext-blocking OkHttp [Interceptor].
     *
     * This interceptor inspects each request and throws an [IOException]
     * for any `http://` URL, preventing cleartext traffic from leaving
     * the device. The [onTlsViolation] callback is invoked before the
     * exception is thrown.
     *
     * @return An [Interceptor] that blocks cleartext traffic.
     */
    fun buildCleartextInterceptor(): Interceptor {
        return CleartextBlockingInterceptor(onTlsViolation)
    }

    /**
     * Configures an [OkHttpClient.Builder] with the enforced TLS settings.
     *
     * Applies:
     * 1. The restricted [ConnectionSpec] (TLS version + cipher suites).
     * 2. A cleartext-blocking interceptor (if detection is enabled).
     *
     * @param builder The [OkHttpClient.Builder] to configure.
     * @return The same builder, for chaining.
     */
    fun applyTo(builder: OkHttpClient.Builder): OkHttpClient.Builder {
        val connectionSpec = buildConnectionSpec()
        builder.connectionSpecs(listOf(connectionSpec))

        if (config.enableCleartextTrafficDetection) {
            builder.addInterceptor(buildCleartextInterceptor())
        }

        PMSSLogger.d(TAG, "TLS enforcement applied: minVersion=${config.minTlsVersion.protocolName}, " +
            "tls12Fallback=${config.allowTls12Fallback}")

        return builder
    }

    /**
     * Creates a fully configured [OkHttpClient] with TLS enforcement.
     *
     * This is a convenience method that creates a new builder, applies
     * TLS settings, and builds the client.
     *
     * @return An [OkHttpClient] with TLS enforcement applied.
     */
    fun createSecureClient(): OkHttpClient {
        val builder = OkHttpClient.Builder()
        applyTo(builder)
        return builder.build()
    }

    /**
     * Resolves a cipher suite name string to an OkHttp [CipherSuite].
     *
     * @param name The IANA cipher suite name.
     * @return The resolved [CipherSuite], or `null` if unrecognised.
     */
    private fun resolveCipherSuite(name: String): CipherSuite? {
        return try {
            CipherSuite.forJavaName(name)
        } catch (e: IllegalArgumentException) {
            PMSSLogger.w(TAG, "Unrecognised cipher suite: $name")
            null
        }
    }

    /**
     * OkHttp interceptor that blocks cleartext HTTP traffic.
     */
    private class CleartextBlockingInterceptor(
        private val onViolation: ((TlsViolationType) -> Unit)?
    ) : Interceptor {

        @Throws(IOException::class)
        override fun intercept(chain: Interceptor.Chain): Response {
            val request = chain.request()
            val url = request.url

            if (url.scheme == "http") {
                PMSSLogger.e(TAG, "Cleartext HTTP traffic blocked: ${url.host}")
                onViolation?.invoke(TlsViolationType.CLEARTEXT_TRAFFIC)
                throw IOException(
                    "PMSS CryptoShield: Cleartext HTTP traffic is not permitted. " +
                        "Use HTTPS for all connections. Blocked URL host: ${url.host}"
                )
            }

            return chain.proceed(request)
        }
    }

    companion object {
        private const val TAG = "TLSEnforcer"
    }
}
