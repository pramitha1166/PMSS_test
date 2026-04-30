/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.enforcement

import android.content.SharedPreferences
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import org.junit.After
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [EnforcementState] — the F8 persistent kill-requested
 * flag store.
 *
 * Since EncryptedSharedPreferences requires the AndroidKeystore runtime
 * we inject a mocked SharedPreferences via [EnforcementState.installForTest].
 */
class EnforcementStateTest {

    private lateinit var prefs: SharedPreferences
    private lateinit var editor: SharedPreferences.Editor

    @Before
    fun setUp() {
        prefs = mockk(relaxed = true)
        editor = mockk(relaxed = true)
        every { prefs.edit() } returns editor
        every { editor.putBoolean(any(), any()) } returns editor
        every { editor.putString(any(), any()) } returns editor
        every { editor.putLong(any(), any()) } returns editor
        every { editor.remove(any()) } returns editor
        every { editor.commit() } returns true

        EnforcementState.installForTest(prefs)
    }

    @After
    fun tearDown() {
        EnforcementState.installForTest(null)
    }

    @Test
    fun `markKillRequested writes all three fields and commits synchronously`() {
        EnforcementState.markKillRequested("FRIDA_DETECTED", 1_700_000_000_000L)

        verify { editor.putBoolean(EnforcementState.KEY_KILL_REQUESTED, true) }
        verify { editor.putString(EnforcementState.KEY_KILL_REASON, "FRIDA_DETECTED") }
        verify { editor.putLong(EnforcementState.KEY_KILL_TIMESTAMP, 1_700_000_000_000L) }
        // commit() — not apply() — because we're moments away from exit_group.
        verify { editor.commit() }
    }

    @Test
    fun `read returns empty snapshot when no flag set`() {
        every { prefs.getBoolean(EnforcementState.KEY_KILL_REQUESTED, false) } returns false
        every { prefs.getString(EnforcementState.KEY_KILL_REASON, null) } returns null
        every { prefs.getLong(EnforcementState.KEY_KILL_TIMESTAMP, 0L) } returns 0L

        val snap = EnforcementState.read()

        assertThat(snap.requested).isFalse()
        assertThat(snap.reason).isNull()
        assertThat(snap.timestampMs).isEqualTo(0L)
    }

    @Test
    fun `read returns populated snapshot after markKillRequested`() {
        every { prefs.getBoolean(EnforcementState.KEY_KILL_REQUESTED, false) } returns true
        every { prefs.getString(EnforcementState.KEY_KILL_REASON, null) } returns "ROOT_DETECTED"
        every { prefs.getLong(EnforcementState.KEY_KILL_TIMESTAMP, 0L) } returns 42L

        val snap = EnforcementState.read()

        assertThat(snap.requested).isTrue()
        assertThat(snap.reason).isEqualTo("ROOT_DETECTED")
        assertThat(snap.timestampMs).isEqualTo(42L)
    }

    @Test
    fun `read with no prefs backend returns safe default`() {
        EnforcementState.installForTest(null)

        val snap = EnforcementState.read()

        assertThat(snap.requested).isFalse()
        assertThat(snap.reason).isNull()
        assertThat(snap.timestampMs).isEqualTo(0L)
    }

    @Test
    fun `markKillRequested with no prefs backend does not throw`() {
        EnforcementState.installForTest(null)

        // Should be a silent no-op rather than crashing the kill path.
        EnforcementState.markKillRequested("X", 0L)
    }

    @Test
    fun `clearKillRequested removes all three keys when called from internal context`() {
        // This test class lives under lk.paymedia.pmss.core.enforcement, so
        // InternalCallerCheck should accept us.
        EnforcementState.clearKillRequested()

        verify { editor.remove(EnforcementState.KEY_KILL_REQUESTED) }
        verify { editor.remove(EnforcementState.KEY_KILL_REASON) }
        verify { editor.remove(EnforcementState.KEY_KILL_TIMESTAMP) }
        verify { editor.commit() }
    }
}
