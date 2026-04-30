/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.config

import android.util.Base64
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockkStatic
import io.mockk.unmockkAll
import lk.paymedia.pmss.core.PMSSConfig
import lk.paymedia.pmss.core.PMSSModuleType
import org.junit.After
import org.junit.Before
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.time.Instant
import java.util.Base64 as JBase64

/**
 * Unit tests for [PMSSConfig.parseActivationToken] focused on claim-extraction
 * correctness (happy paths and payload-shape validation).
 *
 * Signature-verification / issuer / expiry / configUrl allow-list scenarios are
 * covered exclusively by [lk.paymedia.pmss.core.PMSSConfigTokenVerifyTest]; this
 * file intentionally avoids duplicating those assertions.
 *
 * F4 introduced strict RS256 verification, so every token built here is signed
 * with a freshly-generated RSA 2048 keypair that temporarily replaces
 * [PMSSConfig.EMBEDDED_AUTH_PUBLIC_KEY_BASE64] via reflection on the companion
 * var (same pattern used by `PMSSConfigTokenVerifyTest`).
 */
class ActivationTokenTest {

    private lateinit var keyPair: KeyPair
    private lateinit var originalPubKey: String
    private lateinit var originalAllowedPatterns: List<String>
    private var originalAllowInsecure: Boolean = false

    @Before
    fun setUp() {
        // Mock android.util.Base64 to delegate to java.util.Base64, honouring
        // the URL_SAFE flag (bit 8) the way PMSSConfig uses it.
        mockkStatic(Base64::class)
        val urlDecoder = JBase64.getUrlDecoder()
        val mimeDecoder = JBase64.getDecoder()
        every { Base64.decode(any<String>(), any()) } answers {
            val input = firstArg<String>()
            val flags = secondArg<Int>()
            if ((flags and 8) != 0) urlDecoder.decode(input) else mimeDecoder.decode(input.trim())
        }
        every { Base64.decode(any<ByteArray>(), any()) } answers {
            val input = firstArg<ByteArray>()
            val flags = secondArg<Int>()
            if ((flags and 8) != 0) urlDecoder.decode(input) else mimeDecoder.decode(input)
        }

        // Swap embedded public key to a freshly-generated RSA 2048 key for the
        // test scope so signed JWTs verify successfully.
        val gen = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }
        keyPair = gen.generateKeyPair()

        originalPubKey = PMSSConfig.EMBEDDED_AUTH_PUBLIC_KEY_BASE64
        originalAllowedPatterns = PMSSConfig.ALLOWED_CONFIG_URL_PATTERNS
        originalAllowInsecure = PMSSConfig.ALLOW_INSECURE_CONFIG_URL

        PMSSConfig.EMBEDDED_AUTH_PUBLIC_KEY_BASE64 =
            JBase64.getEncoder().encodeToString(keyPair.public.encoded)
        PMSSConfig.ALLOWED_CONFIG_URL_PATTERNS = listOf("https://*.paymedia.lk")
        PMSSConfig.ALLOW_INSECURE_CONFIG_URL = false
    }

    @After
    fun tearDown() {
        PMSSConfig.EMBEDDED_AUTH_PUBLIC_KEY_BASE64 = originalPubKey
        PMSSConfig.ALLOWED_CONFIG_URL_PATTERNS = originalAllowedPatterns
        PMSSConfig.ALLOW_INSECURE_CONFIG_URL = originalAllowInsecure
        unmockkAll()
    }

    // ---------------------------------------------------------------------
    // Helpers — mirrors PMSSConfigTokenVerifyTest so both files sign identically.
    // ---------------------------------------------------------------------

    private val urlEncoder = JBase64.getUrlEncoder().withoutPadding()

    private fun b64Url(bytes: ByteArray) = urlEncoder.encodeToString(bytes)
    private fun b64Url(s: String) = b64Url(s.toByteArray(Charsets.UTF_8))

    private fun sign(signingInput: String): String {
        val sig = Signature.getInstance("SHA256withRSA")
        sig.initSign(keyPair.private)
        sig.update(signingInput.toByteArray(Charsets.UTF_8))
        return b64Url(sig.sign())
    }

    /**
     * Builds a signed RS256 JWT with the given payload JSON. The caller supplies
     * the full payload; this helper just handles base64url-encoding and signing.
     */
    private fun generateSignedToken(payloadJson: String): String {
        val h = b64Url("""{"alg":"RS256","typ":"JWT"}""")
        val p = b64Url(payloadJson)
        val signingInput = "$h.$p"
        return "$signingInput.${sign(signingInput)}"
    }

    private fun futureExp(): Long = Instant.now().plusSeconds(3600).epochSecond

    // ---------------------------------------------------------------------
    // Tests
    // ---------------------------------------------------------------------

    @Test
    fun `valid JWT with all pmss claims extracts fields correctly`() {
        val payloadJson = """
        {
            "iss": "pmss.paymedia.lk",
            "sub": "token-subject-uuid",
            "exp": ${futureExp()},
            "iat": ${Instant.now().epochSecond},
            "pmss": {
                "org_id": "org-uuid-1234",
                "org_slug": "testbank",
                "app_id": "app-uuid-5678",
                "bundle_id": "lk.paymedia.pmss.sample",
                "platform": "android",
                "environment": "staging",
                "modules": ["APPSHIELD", "RATSHIELD", "DEVICESHIELD", "OVERLAYSHIELD"],
                "config_url": "https://config.paymedia.lk/v1",
                "mad_quota": 100000
            }
        }
        """.trimIndent()

        val config = PMSSConfig(activationToken = generateSignedToken(payloadJson))
        config.parseActivationToken()

        assertThat(config.appId).isEqualTo("app-uuid-5678")
        assertThat(config.orgId).isEqualTo("org-uuid-1234")
        assertThat(config.orgSlug).isEqualTo("testbank")
        assertThat(config.configUrl).isEqualTo("https://config.paymedia.lk/v1")
        assertThat(config.environment).isEqualTo(PMSSConfig.Environment.STAGING)
        assertThat(config.madQuota).isEqualTo(100000L)
        assertThat(config.modules).containsExactly(
            PMSSModuleType.APPSHIELD,
            PMSSModuleType.RATSHIELD,
            PMSSModuleType.DEVICESHIELD,
            PMSSModuleType.OVERLAYSHIELD
        )
    }

    @Test
    fun `valid JWT with dev environment maps correctly`() {
        val payloadJson = """
        {
            "iss": "pmss.paymedia.lk",
            "exp": ${futureExp()},
            "pmss": {
                "org_id": "org-1",
                "org_slug": "devorg",
                "app_id": "app-1",
                "environment": "dev",
                "modules": ["APPSHIELD"]
            }
        }
        """.trimIndent()

        val config = PMSSConfig(activationToken = generateSignedToken(payloadJson))
        config.parseActivationToken()

        assertThat(config.environment).isEqualTo(PMSSConfig.Environment.DEV)
    }

    @Test
    fun `valid JWT with production environment maps correctly`() {
        val payloadJson = """
        {
            "iss": "pmss.paymedia.lk",
            "exp": ${futureExp()},
            "pmss": {
                "org_id": "org-1",
                "org_slug": "prodorg",
                "app_id": "app-1",
                "environment": "production",
                "modules": ["DEVICESHIELD"]
            }
        }
        """.trimIndent()

        val config = PMSSConfig(activationToken = generateSignedToken(payloadJson))
        config.parseActivationToken()

        assertThat(config.environment).isEqualTo(PMSSConfig.Environment.PRODUCTION)
    }

    @Test
    fun `sandbox environment string maps to DEV`() {
        val payloadJson = """
        {
            "iss": "pmss.paymedia.lk",
            "exp": ${futureExp()},
            "pmss": {
                "org_id": "org-1",
                "org_slug": "sandboxorg",
                "app_id": "app-1",
                "environment": "sandbox",
                "modules": ["APPSHIELD"]
            }
        }
        """.trimIndent()

        val config = PMSSConfig(activationToken = generateSignedToken(payloadJson))
        config.parseActivationToken()

        assertThat(config.environment).isEqualTo(PMSSConfig.Environment.DEV)
    }

    @Test(expected = IllegalStateException::class)
    fun `JWT with missing pmss claim throws`() {
        val payloadJson = """
        {
            "iss": "pmss.paymedia.lk",
            "sub": "some-uuid",
            "exp": ${futureExp()}
        }
        """.trimIndent()

        val config = PMSSConfig(activationToken = generateSignedToken(payloadJson))
        config.parseActivationToken()
    }

    @Test(expected = IllegalStateException::class)
    fun `JWT with pmss claim missing org_id throws`() {
        val payloadJson = """
        {
            "iss": "pmss.paymedia.lk",
            "exp": ${futureExp()},
            "pmss": {
                "org_slug": "testbank",
                "app_id": "app-1",
                "modules": ["APPSHIELD"]
            }
        }
        """.trimIndent()

        val config = PMSSConfig(activationToken = generateSignedToken(payloadJson))
        config.parseActivationToken()
    }

    @Test(expected = IllegalStateException::class)
    fun `JWT with pmss claim missing app_id throws`() {
        val payloadJson = """
        {
            "iss": "pmss.paymedia.lk",
            "exp": ${futureExp()},
            "pmss": {
                "org_id": "org-1",
                "org_slug": "testbank",
                "modules": ["APPSHIELD"]
            }
        }
        """.trimIndent()

        val config = PMSSConfig(activationToken = generateSignedToken(payloadJson))
        config.parseActivationToken()
    }

    @Test(expected = IllegalArgumentException::class)
    fun `null activation token throws`() {
        val config = PMSSConfig(activationToken = null)
        config.parseActivationToken()
    }

    @Test
    fun `JWT with unknown module names ignores them gracefully`() {
        val payloadJson = """
        {
            "iss": "pmss.paymedia.lk",
            "exp": ${futureExp()},
            "pmss": {
                "org_id": "org-1",
                "org_slug": "testorg",
                "app_id": "app-1",
                "modules": ["APPSHIELD", "UNKNOWNMODULE", "DEVICESHIELD"]
            }
        }
        """.trimIndent()

        val config = PMSSConfig(activationToken = generateSignedToken(payloadJson))
        config.parseActivationToken()

        // Unknown module names are silently dropped via mapNotNull
        assertThat(config.modules).containsExactly(
            PMSSModuleType.APPSHIELD,
            PMSSModuleType.DEVICESHIELD
        )
    }
}
