/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.config

import android.content.Context
import android.content.SharedPreferences
import com.google.common.truth.Truth.assertThat
import io.mockk.Runs
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.slot
import io.mockk.unmockkAll
import io.mockk.verify
import lk.paymedia.pmss.core.PMSSConfig
import lk.paymedia.pmss.core.event.EventReporter
import lk.paymedia.pmss.core.models.Severity
import lk.paymedia.pmss.core.models.ThreatClass
import lk.paymedia.pmss.core.models.ThreatEvent
import lk.paymedia.pmss.core.security.SecureKeyStore
import lk.paymedia.pmss.core.util.HmacUtil
import lk.paymedia.pmss.core.util.PMSSLogger
import org.junit.After
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [ConfigManager.processKillSwitch] — F14 regression coverage.
 *
 * Verifies the three-way outcome introduced to stop an attacker-supplied
 * malformed `kill_switch` field from silently masquerading as an absent one:
 *
 *  1. Absent       -> DEBUG log only, no event.
 *  2. Malformed    -> WARN log + CONFIG_TAMPERING HIGH event.
 *  3. Sig-invalid  -> ERROR log + CONFIG_TAMPERING CRITICAL event.
 *  4. Valid        -> existing happy path (not re-tested here).
 */
class ConfigManagerTest {

    private lateinit var context: Context
    private lateinit var sdkConfig: PMSSConfig
    private lateinit var secureKeyStore: SecureKeyStore
    private lateinit var eventReporter: EventReporter
    private lateinit var manager: ConfigManager

    @Before
    fun setUp() {
        context = mockk(relaxed = true)
        sdkConfig = PMSSConfig(appId = "test-app").also {
            it.configUrl = "https://example.invalid"
            it.offlineMode = true
        }
        secureKeyStore = mockk(relaxed = true)
        eventReporter = mockk(relaxed = true)
        every { eventReporter.report(any()) } just Runs

        // PMSSLogger is a Kotlin `object`; mock it to silence/verify log calls.
        mockkObject(PMSSLogger)
        every { PMSSLogger.d(any(), any()) } just Runs
        every { PMSSLogger.i(any(), any()) } just Runs
        every { PMSSLogger.w(any(), any()) } just Runs
        every { PMSSLogger.w(any(), any(), any()) } just Runs
        every { PMSSLogger.e(any(), any()) } just Runs
        every { PMSSLogger.e(any(), any(), any()) } just Runs

        manager = ConfigManager(context, sdkConfig, secureKeyStore).apply {
            eventReporter = this@ConfigManagerTest.eventReporter
            deviceHash = "device-h"
            sessionHash = "session-h"
            sdkVersion = "1.0.0"
        }
    }

    @After
    fun tearDown() {
        unmockkAll()
    }

    // ─── Outcome 1: Absent ──────────────────────────────────────────────

    @Test
    fun `absent kill_switch field emits no event and no warning`() {
        val body = """{"version": 1, "rules": []}"""

        manager.processKillSwitch(body)

        verify(exactly = 0) { eventReporter.report(any()) }
        verify(exactly = 0) { PMSSLogger.w(any(), any()) }
        verify(exactly = 0) { PMSSLogger.w(any(), any(), any()) }
        verify(exactly = 0) { PMSSLogger.e(any(), any()) }
        verify(exactly = 0) { PMSSLogger.e(any(), any(), any()) }
        // DEBUG log is expected
        verify(atLeast = 1) { PMSSLogger.d(any(), match<String> { it.contains("No kill switch") }) }
    }

    @Test
    fun `unparseable body logs debug and emits no event`() {
        val body = "not-json-at-all"

        manager.processKillSwitch(body)

        verify(exactly = 0) { eventReporter.report(any()) }
        verify(exactly = 0) { PMSSLogger.w(any(), any()) }
    }

    // ─── Outcome 2: Malformed ───────────────────────────────────────────

    @Test
    fun `malformed kill_switch as string emits HIGH CONFIG_TAMPERING event`() {
        val body = """{"kill_switch": "corrupted"}"""
        val captured = slot<ThreatEvent>()
        every { eventReporter.report(capture(captured)) } just Runs

        manager.processKillSwitch(body)

        verify(exactly = 1) { eventReporter.report(any()) }
        assertThat(captured.captured.threatClass).isEqualTo(ThreatClass.CONFIG_TAMPERING)
        assertThat(captured.captured.severity).isEqualTo(Severity.HIGH)
        assertThat(captured.captured.offenderPkg).isEqualTo("kill_switch:malformed")

        // WARN log was emitted, and crucially it does NOT contain the raw
        // kill_switch value — the redaction rule.
        verify(atLeast = 1) {
            PMSSLogger.w(
                any(),
                match<String> {
                    it.contains("malformed") &&
                        !it.contains("corrupted")
                }
            )
        }
    }

    @Test
    fun `malformed kill_switch missing signature emits HIGH event`() {
        val body = """{"kill_switch": {"payload": "abc"}}"""

        manager.processKillSwitch(body)

        verify(exactly = 1) {
            eventReporter.report(match {
                it.threatClass == ThreatClass.CONFIG_TAMPERING &&
                    it.severity == Severity.HIGH
            })
        }
    }

    @Test
    fun `malformed kill_switch with non-string payload emits HIGH event`() {
        val body = """{"kill_switch": {"payload": 42, "signature": "sig"}}"""

        manager.processKillSwitch(body)

        verify(exactly = 1) {
            eventReporter.report(match {
                it.threatClass == ThreatClass.CONFIG_TAMPERING &&
                    it.severity == Severity.HIGH
            })
        }
    }

    // ─── Outcome 3: Present but signature-invalid ──────────────────────

    @Test
    fun `signature-invalid kill_switch emits CRITICAL CONFIG_TAMPERING event`() {
        // The embedded verifier uses a placeholder public key, so any
        // real-looking signed payload will fail signature verification
        // and return INVALID_SIGNATURE.
        val body = """
            {
                "kill_switch": {
                    "payload": "{\"action\":\"disable_enforcement\",\"app_id\":\"test-app\"}",
                    "signature": "AAECAwQFBg=="
                }
            }
        """.trimIndent()

        val captured = slot<ThreatEvent>()
        every { eventReporter.report(capture(captured)) } just Runs

        manager.processKillSwitch(body)

        verify(exactly = 1) { eventReporter.report(any()) }
        assertThat(captured.captured.threatClass).isEqualTo(ThreatClass.CONFIG_TAMPERING)
        assertThat(captured.captured.severity).isEqualTo(Severity.CRITICAL)
        assertThat(captured.captured.offenderPkg).isEqualTo("kill_switch:signature_invalid")

        // ERROR log was emitted and does NOT contain the raw signature.
        verify(atLeast = 1) {
            PMSSLogger.e(
                any(),
                match<String> {
                    it.contains("verification failed") &&
                        !it.contains("AAECAwQFBg==")
                }
            )
        }
    }

    // ─── Event-reporter wiring ──────────────────────────────────────────

    @Test
    fun `anomaly detected without wired EventReporter does not throw`() {
        manager.eventReporter = null
        val body = """{"kill_switch": "corrupted"}"""

        // Should log debug + warn, but not throw and not attempt report.
        manager.processKillSwitch(body)

        verify(exactly = 0) { eventReporter.report(any()) }
    }

    // ─── F5: Signed-cache re-verification on cold start ─────────────────

    /**
     * Wires a [SharedPreferences] mock into [context] so that the
     * lazy `prefs` in [ConfigManager] resolves to it. Returns the
     * underlying editor mock so tests can assert on [SharedPreferences.Editor.remove]
     * invocations for the tamper-discard path.
     */
    private fun installPrefsMock(
        cachedJson: String?,
        cachedSignature: String?,
        cachedTimestamp: Long
    ): SharedPreferences.Editor {
        val editor = mockk<SharedPreferences.Editor>(relaxed = true)
        every { editor.putString(any(), any()) } returns editor
        every { editor.putLong(any(), any()) } returns editor
        every { editor.remove(any()) } returns editor
        every { editor.apply() } just Runs

        val sp = mockk<SharedPreferences>(relaxed = true)
        every { sp.getString("policy_config", null) } returns cachedJson
        every { sp.getString("policy_config_signature", null) } returns cachedSignature
        every { sp.getLong("config_timestamp", 0L) } returns cachedTimestamp
        every { sp.edit() } returns editor

        every { context.getSharedPreferences(any(), any()) } returns sp
        return editor
    }

    @Test
    fun `tampered cache with invalid signature is discarded and emits CONFIG_TAMPERING event`() {
        // Recent cache (age well under STALE_KEY_THRESHOLD_MS) so an
        // invalid signature is classified as on-device tampering, not
        // legitimate key rotation.
        val recent = System.currentTimeMillis() - 60_000L // 1 minute ago
        val editor = installPrefsMock(
            cachedJson = """{"version":99,"rules":[]}""",
            cachedSignature = "deadbeef",
            cachedTimestamp = recent
        )

        // secureKeyStore.getOrCreateHmacKey returns a relaxed-mock key; the
        // F11 SecretKey-based verify path is stubbed to always return false
        // so signature verification fails regardless of key material.
        val hmacKey = mockk<javax.crypto.SecretKey>(relaxed = true)
        every { secureKeyStore.getOrCreateHmacKey(any()) } returns hmacKey
        mockkObject(HmacUtil)
        every { HmacUtil.verify(any<javax.crypto.SecretKey>(), any(), any()) } returns false

        val localManager = ConfigManager(context, sdkConfig, secureKeyStore).apply {
            eventReporter = this@ConfigManagerTest.eventReporter
            deviceHash = "device-h"
            sessionHash = "session-h"
            sdkVersion = "1.0.0"
        }

        // start() in offlineMode=true triggers loadCachedConfig but skips
        // any network polling.
        localManager.start()

        // Tamper event was emitted with HIGH severity.
        val captured = slot<ThreatEvent>()
        verify(exactly = 1) { eventReporter.report(capture(captured)) }
        assertThat(captured.captured.threatClass).isEqualTo(ThreatClass.CONFIG_TAMPERING)
        assertThat(captured.captured.severity).isEqualTo(Severity.HIGH)
        assertThat(captured.captured.offenderPkg).isEqualTo("config_cache:signature_invalid")

        // Cache was cleared (both JSON and signature keys removed).
        verify { editor.remove("policy_config") }
        verify { editor.remove("policy_config_signature") }
        verify { editor.remove("config_timestamp") }

        // The tampered policy must NOT have been applied.
        assertThat(localManager.currentConfig.version).isNotEqualTo(99)
    }

    @Test
    fun `legacy cache without signature is discarded with INFO migration log`() {
        installPrefsMock(
            cachedJson = """{"version":7,"rules":[]}""",
            cachedSignature = null,
            cachedTimestamp = System.currentTimeMillis()
        )

        val localManager = ConfigManager(context, sdkConfig, secureKeyStore).apply {
            eventReporter = this@ConfigManagerTest.eventReporter
        }

        localManager.start()

        // No tamper event — legacy migration is not an attack indicator.
        verify(exactly = 0) { eventReporter.report(any()) }
        verify(atLeast = 1) {
            PMSSLogger.i(
                any(),
                match<String> { it.contains("Migrating cache format") }
            )
        }
        // Legacy (unsigned) policy must not have been applied.
        assertThat(localManager.currentConfig.version).isNotEqualTo(7)
    }
}
