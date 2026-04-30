/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core

import android.util.Base64
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockkStatic
import io.mockk.unmockkAll
import org.junit.After
import org.junit.Before
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.time.Instant
import java.util.Base64 as JBase64

/**
 * Security finding F4 — verifies that [PMSSConfig.parseActivationToken] cryptographically
 * validates the JWT signature (RS256) against the embedded PayMedia K-AUTH public key
 * before trusting any claim. Also covers issuer / expiry / configUrl allow-list checks.
 */
class PMSSConfigTokenVerifyTest {

    private lateinit var keyPair: KeyPair
    private lateinit var originalPubKey: String
    private lateinit var originalAllowedPatterns: List<String>
    private var originalAllowInsecure: Boolean = false

    @Before
    fun setUp() {
        // android.util.Base64 -> java.util.Base64 (url-safe)
        mockkStatic(Base64::class)
        val urlDecoder = JBase64.getUrlDecoder()
        val mimeDecoder = JBase64.getDecoder()
        every { Base64.decode(any<String>(), any()) } answers {
            val input = firstArg<String>()
            val flags = secondArg<Int>()
            // DEFAULT (flags == 0) uses standard decoder; URL_SAFE uses url decoder.
            // Values of android.util.Base64 flags: DEFAULT=0, URL_SAFE=8.
            if ((flags and 8) != 0) {
                urlDecoder.decode(input)
            } else {
                mimeDecoder.decode(input.trim())
            }
        }
        every { Base64.decode(any<ByteArray>(), any()) } answers {
            val input = firstArg<ByteArray>()
            val flags = secondArg<Int>()
            if ((flags and 8) != 0) {
                urlDecoder.decode(input)
            } else {
                mimeDecoder.decode(input)
            }
        }

        // Generate a fresh RSA 2048 keypair and swap the embedded public key.
        val gen = KeyPairGenerator.getInstance("RSA")
        gen.initialize(2048)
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
    // Helpers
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

    private fun buildJwt(
        headerJson: String = """{"alg":"RS256","typ":"JWT"}""",
        payloadJson: String,
        signer: (String) -> String = ::sign
    ): String {
        val h = b64Url(headerJson)
        val p = b64Url(payloadJson)
        val signingInput = "$h.$p"
        return "$signingInput.${signer(signingInput)}"
    }

    private fun futureExp(): Long = Instant.now().plusSeconds(3600).epochSecond
    private fun pastExp(): Long = Instant.now().minusSeconds(3600).epochSecond

    private fun defaultPayload(
        exp: Long = futureExp(),
        iss: String = "pmss.paymedia.lk",
        configUrl: String = "https://config.paymedia.lk/v1"
    ): String = """
        {
            "iss": "$iss",
            "exp": $exp,
            "iat": ${Instant.now().epochSecond},
            "pmss": {
                "org_id": "org-1",
                "org_slug": "testbank",
                "app_id": "app-1",
                "environment": "production",
                "modules": ["APPSHIELD"],
                "config_url": "$configUrl",
                "mad_quota": 1000
            }
        }
    """.trimIndent()

    // ---------------------------------------------------------------------
    // Tests
    // ---------------------------------------------------------------------

    @Test
    fun `valid signed RS256 token populates claims`() {
        val jwt = buildJwt(payloadJson = defaultPayload())
        val config = PMSSConfig(activationToken = jwt)

        config.parseActivationToken()

        assertThat(config.appId).isEqualTo("app-1")
        assertThat(config.orgId).isEqualTo("org-1")
        assertThat(config.orgSlug).isEqualTo("testbank")
        assertThat(config.configUrl).isEqualTo("https://config.paymedia.lk/v1")
        assertThat(config.environment).isEqualTo(PMSSConfig.Environment.PRODUCTION)
        assertThat(config.madQuota).isEqualTo(1000L)
        assertThat(config.modules).containsExactly(PMSSModuleType.APPSHIELD)
    }

    @Test(expected = IllegalStateException::class)
    fun `forged token with alg none is rejected`() {
        val header = """{"alg":"none","typ":"JWT"}"""
        val jwt = buildJwt(
            headerJson = header,
            payloadJson = defaultPayload(),
            signer = { "" }
        )
        PMSSConfig(activationToken = jwt).parseActivationToken()
    }

    @Test(expected = IllegalStateException::class)
    fun `forged token with symmetric HS256 alg is rejected`() {
        val header = """{"alg":"HS256","typ":"JWT"}"""
        // Use our RSA signer; alg check must fire before signature check.
        val jwt = buildJwt(headerJson = header, payloadJson = defaultPayload())
        PMSSConfig(activationToken = jwt).parseActivationToken()
    }

    @Test(expected = IllegalStateException::class)
    fun `RS256 token signed with a different key is rejected`() {
        // Sign with a foreign key — verification must fail.
        val foreign = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val jwt = buildJwt(payloadJson = defaultPayload(), signer = { si ->
            val sig = Signature.getInstance("SHA256withRSA")
            sig.initSign(foreign.private)
            sig.update(si.toByteArray(Charsets.UTF_8))
            b64Url(sig.sign())
        })
        PMSSConfig(activationToken = jwt).parseActivationToken()
    }

    @Test(expected = IllegalStateException::class)
    fun `valid signature but wrong issuer is rejected`() {
        val jwt = buildJwt(payloadJson = defaultPayload(iss = "evil.example.com"))
        PMSSConfig(activationToken = jwt).parseActivationToken()
    }

    @Test(expected = IllegalStateException::class)
    fun `valid signature but expired exp is rejected`() {
        val jwt = buildJwt(payloadJson = defaultPayload(exp = pastExp()))
        PMSSConfig(activationToken = jwt).parseActivationToken()
    }

    @Test(expected = IllegalStateException::class)
    fun `valid signature but configUrl outside allow-list is rejected`() {
        val jwt = buildJwt(
            payloadJson = defaultPayload(configUrl = "https://attacker.com/v1")
        )
        PMSSConfig(activationToken = jwt).parseActivationToken()
    }

    @Test
    fun `insecure http configUrl accepted only when bypass enabled and env is DEV or STAGING`() {
        PMSSConfig.ALLOW_INSECURE_CONFIG_URL = true
        val payload = """
            {
                "iss": "pmss.paymedia.lk",
                "exp": ${futureExp()},
                "pmss": {
                    "org_id": "o", "org_slug": "s", "app_id": "a",
                    "environment": "dev",
                    "modules": ["APPSHIELD"],
                    "config_url": "http://98.92.67.177"
                }
            }
        """.trimIndent()
        val jwt = buildJwt(payloadJson = payload)
        val config = PMSSConfig(activationToken = jwt)
        config.parseActivationToken()
        assertThat(config.configUrl).isEqualTo("http://98.92.67.177")
        assertThat(config.environment).isEqualTo(PMSSConfig.Environment.DEV)
    }

    @Test(expected = IllegalStateException::class)
    fun `placeholder public key at runtime fails fast`() {
        PMSSConfig.EMBEDDED_AUTH_PUBLIC_KEY_BASE64 = "REPLACE_WITH_ACTUAL_AUTH_PUBLIC_KEY"
        val jwt = buildJwt(payloadJson = defaultPayload())
        PMSSConfig(activationToken = jwt).parseActivationToken()
    }

    @Test(expected = IllegalStateException::class)
    fun `malformed JWT with fewer than 3 parts still throws`() {
        PMSSConfig(activationToken = "only.twoparts").parseActivationToken()
    }

    @Test(expected = IllegalStateException::class)
    fun `missing exp claim is rejected`() {
        val payload = """
            {
                "iss": "pmss.paymedia.lk",
                "pmss": { "org_id": "o", "org_slug": "s", "app_id": "a",
                          "modules": ["APPSHIELD"],
                          "config_url": "https://config.paymedia.lk/v1" }
            }
        """.trimIndent()
        val jwt = buildJwt(payloadJson = payload)
        PMSSConfig(activationToken = jwt).parseActivationToken()
    }
}
