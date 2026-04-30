/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.killswitch

import android.content.Context
import android.content.SharedPreferences
import com.google.common.truth.Truth.assertThat
import io.mockk.Runs
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.unmockkAll
import lk.paymedia.pmss.core.util.PMSSLogger
import org.junit.After
import org.junit.Before
import org.junit.Test
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Unit tests for [KillSwitchVerifier] replay-protection persistence (F6).
 *
 * Covers:
 *  1. Nonce rejected after simulated process restart (state reloaded from prefs).
 *  2. Monotonic `issuedAt` enforcement — older payloads are rejected even with a fresh nonce.
 *  3. `seenNonces` size is bounded (<= 1024) under sustained accept traffic.
 *  4. Prefs failure degrades gracefully (WARN log, no throw, in-memory still works).
 *
 * These tests exercise [KillSwitchVerifier.verifyPayloadInternal] directly
 * because the embedded ECDSA public key is a build-time placeholder, so the
 * public [KillSwitchVerifier.verify] rejects everything with INVALID_SIGNATURE.
 */
class KillSwitchVerifierTest {

    private lateinit var fakePrefs: InMemorySharedPreferences
    private lateinit var context: Context

    private val isoFormat = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }

    @Before
    fun setUp() {
        fakePrefs = InMemorySharedPreferences()
        context = mockk(relaxed = true)
        every {
            context.getSharedPreferences(any(), any())
        } returns fakePrefs

        mockkObject(PMSSLogger)
        every { PMSSLogger.i(any(), any()) } just Runs
        every { PMSSLogger.d(any(), any()) } just Runs
        every { PMSSLogger.w(any(), any<String>()) } just Runs
        every { PMSSLogger.w(any(), any<String>(), any()) } just Runs
        every { PMSSLogger.e(any(), any<String>()) } just Runs
        every { PMSSLogger.e(any(), any<String>(), any()) } just Runs

        KillSwitchVerifier.resetForTest()
    }

    @After
    fun tearDown() {
        KillSwitchVerifier.resetForTest()
        unmockkAll()
    }

    // ---------------------------------------------------------------------
    // Case 1: nonce rejected after a simulated process restart
    // ---------------------------------------------------------------------
    @Test
    fun `nonce rejected after restart`() {
        val payload = buildPayload(
            nonce = "nonce-restart-1",
            issuedAtMs = System.currentTimeMillis() - 60_000,
            expiresAtMs = System.currentTimeMillis() + 60 * 60_000
        )

        // First "launch" — accept the payload and persist.
        val first = KillSwitchVerifier.getInstance()
        first.initialize(context)
        val firstResult = first.verifyPayloadInternal(payload, APP_ID, SDK_VERSION)
        assertThat(firstResult).isEqualTo(KillSwitchVerifier.VerificationResult.VALID)
        assertThat(fakePrefs.getString(KillSwitchVerifier.KEY_SEEN_NONCES, null))
            .contains("nonce-restart-1")

        // Simulate process restart — drop the singleton, keep the prefs.
        KillSwitchVerifier.resetForTest()
        val second = KillSwitchVerifier.getInstance()
        second.initialize(context)

        val replayResult = second.verifyPayloadInternal(payload, APP_ID, SDK_VERSION)
        assertThat(replayResult)
            .isEqualTo(KillSwitchVerifier.VerificationResult.REPLAY_DETECTED)
    }

    // ---------------------------------------------------------------------
    // Case 2: monotonic issuedAt enforced
    // ---------------------------------------------------------------------
    @Test
    fun `monotonic issuedAt enforced`() {
        val verifier = KillSwitchVerifier.getInstance()
        verifier.initialize(context)

        val now = System.currentTimeMillis()
        val payloadA = buildPayload(
            nonce = "nonce-A",
            issuedAtMs = now - 60_000,
            expiresAtMs = now + 60 * 60_000
        )
        val payloadB = buildPayload(
            nonce = "nonce-B-older",
            issuedAtMs = now - 5 * 60_000, // strictly before A's issuedAt
            expiresAtMs = now + 60 * 60_000
        )

        val a = verifier.verifyPayloadInternal(payloadA, APP_ID, SDK_VERSION)
        assertThat(a).isEqualTo(KillSwitchVerifier.VerificationResult.VALID)

        val b = verifier.verifyPayloadInternal(payloadB, APP_ID, SDK_VERSION)
        assertThat(b).isEqualTo(KillSwitchVerifier.VerificationResult.REPLAY_DETECTED)
    }

    // ---------------------------------------------------------------------
    // Case 3: seenNonces bounded at <= 1024
    // ---------------------------------------------------------------------
    @Test
    fun `seenNonces bounded`() {
        val verifier = KillSwitchVerifier.getInstance()
        verifier.initialize(context)

        // Use a fixed issuedAt so the monotonic check never blocks new nonces.
        val now = System.currentTimeMillis()
        val issuedAt = now - 60_000
        val expiresAt = now + 60 * 60_000
        val issuedAtIso = isoFormat.format(Date(issuedAt))
        val expiresAtIso = isoFormat.format(Date(expiresAt))

        repeat(2_000) { i ->
            val payload = KillSwitchPayload(
                action = "disable_enforcement",
                appId = APP_ID,
                sdkVersions = ">=1.0.0",
                issuedAt = issuedAtIso,
                expiresAt = expiresAtIso,
                nonce = "nonce-bound-$i",
                reason = "load test"
            )
            verifier.verifyPayloadInternal(payload, APP_ID, SDK_VERSION)
        }

        assertThat(verifier.seenNonceCountForTest())
            .isAtMost(KillSwitchVerifier.MAX_PERSISTED_NONCES)
    }

    // ---------------------------------------------------------------------
    // Case 4: prefs failure degrades gracefully
    // ---------------------------------------------------------------------
    @Test
    fun `prefs failure degrades gracefully`() {
        val brokenContext: Context = mockk(relaxed = true)
        every {
            brokenContext.getSharedPreferences(any(), any())
        } throws RuntimeException("no prefs available")

        val verifier = KillSwitchVerifier.getInstance()
        // Must not throw even though both EncryptedSharedPreferences.create
        // and context.getSharedPreferences blow up.
        verifier.initialize(brokenContext)

        // Subsequent verify must still work in-memory.
        val payload = buildPayload(
            nonce = "nonce-inmem",
            issuedAtMs = System.currentTimeMillis() - 60_000,
            expiresAtMs = System.currentTimeMillis() + 60 * 60_000
        )
        val result = verifier.verifyPayloadInternal(payload, APP_ID, SDK_VERSION)
        assertThat(result).isEqualTo(KillSwitchVerifier.VerificationResult.VALID)

        // Replay the same nonce in-memory — still caught.
        val replay = verifier.verifyPayloadInternal(payload, APP_ID, SDK_VERSION)
        assertThat(replay).isEqualTo(KillSwitchVerifier.VerificationResult.REPLAY_DETECTED)
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------
    private fun buildPayload(
        nonce: String,
        issuedAtMs: Long,
        expiresAtMs: Long
    ): KillSwitchPayload = KillSwitchPayload(
        action = "disable_enforcement",
        appId = APP_ID,
        sdkVersions = ">=1.0.0",
        issuedAt = isoFormat.format(Date(issuedAtMs)),
        expiresAt = isoFormat.format(Date(expiresAtMs)),
        nonce = nonce,
        reason = "unit test"
    )

    companion object {
        private const val APP_ID = "com.example.test"
        private const val SDK_VERSION = "1.0.0"
    }
}

/**
 * Minimal in-memory [SharedPreferences] that survives a
 * [KillSwitchVerifier.resetForTest] so we can simulate a process restart
 * with the prefs file still on disk.
 */
private class InMemorySharedPreferences : SharedPreferences {
    private val store = mutableMapOf<String, Any?>()

    override fun getAll(): Map<String, *> = store.toMap()
    override fun getString(key: String, defValue: String?): String? =
        (store[key] as? String) ?: defValue
    override fun getStringSet(key: String, defValues: Set<String>?): Set<String>? =
        @Suppress("UNCHECKED_CAST")
        (store[key] as? Set<String>) ?: defValues
    override fun getInt(key: String, defValue: Int): Int =
        (store[key] as? Int) ?: defValue
    override fun getLong(key: String, defValue: Long): Long =
        (store[key] as? Long) ?: defValue
    override fun getFloat(key: String, defValue: Float): Float =
        (store[key] as? Float) ?: defValue
    override fun getBoolean(key: String, defValue: Boolean): Boolean =
        (store[key] as? Boolean) ?: defValue
    override fun contains(key: String): Boolean = store.containsKey(key)
    override fun edit(): SharedPreferences.Editor = Editor()
    override fun registerOnSharedPreferenceChangeListener(
        listener: SharedPreferences.OnSharedPreferenceChangeListener?
    ) = Unit
    override fun unregisterOnSharedPreferenceChangeListener(
        listener: SharedPreferences.OnSharedPreferenceChangeListener?
    ) = Unit

    private inner class Editor : SharedPreferences.Editor {
        private val pending = mutableMapOf<String, Any?>()
        private val removals = mutableSetOf<String>()
        private var clear = false

        override fun putString(key: String, value: String?) = apply { pending[key] = value }
        override fun putStringSet(key: String, values: Set<String>?) =
            apply { pending[key] = values }
        override fun putInt(key: String, value: Int) = apply { pending[key] = value }
        override fun putLong(key: String, value: Long) = apply { pending[key] = value }
        override fun putFloat(key: String, value: Float) = apply { pending[key] = value }
        override fun putBoolean(key: String, value: Boolean) = apply { pending[key] = value }
        override fun remove(key: String) = apply { removals.add(key) }
        override fun clear() = apply { clear = true }

        override fun commit(): Boolean {
            apply()
            return true
        }
        override fun apply() {
            if (clear) store.clear()
            removals.forEach { store.remove(it) }
            store.putAll(pending)
        }
    }
}
