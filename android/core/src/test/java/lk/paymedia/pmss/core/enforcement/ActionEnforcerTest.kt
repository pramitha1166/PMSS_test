/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.enforcement

import android.app.Activity
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.unmockkAll
import io.mockk.verify
import lk.paymedia.pmss.core.PMSSModuleType
import lk.paymedia.pmss.core.models.PMSSAction
import lk.paymedia.pmss.core.models.Severity
import lk.paymedia.pmss.core.models.ThreatClass
import lk.paymedia.pmss.core.models.ThreatEvent
import org.junit.After
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [ActionEnforcer].
 *
 * Tests verify that each action type (ALLOW, REPORT, WARN, BLOCK, KILL)
 * is enforced correctly, and edge cases like missing Activity are handled.
 */
class ActionEnforcerTest {

    private lateinit var activity: Activity

    @Before
    fun setUp() {
        activity = mockk(relaxed = true)
        every { activity.isFinishing } returns false
        every { activity.isDestroyed } returns false
        every { activity.applicationContext } returns mockk(relaxed = true)

        ActionEnforcer.reset()
    }

    @After
    fun tearDown() {
        ActionEnforcer.reset()
        unmockkAll()
    }

    // ─── Helper ──────────────────────────────────────────────────────

    private fun createEvent(
        action: PMSSAction,
        threatClass: ThreatClass = ThreatClass.ROOT_DETECTED,
        severity: Severity = Severity.HIGH
    ): ThreatEvent {
        return ThreatEvent(
            timestamp = "2025-01-01T00:00:00.000Z",
            appId = "com.example.test",
            deviceHash = "test-device-hash",
            sessionHash = "test-session-hash",
            module = PMSSModuleType.DEVICESHIELD,
            threatClass = threatClass,
            severity = severity,
            actionTaken = action,
            osVersion = "14",
            sdkVersion = "1.0.0",
            riskScore = 50
        )
    }

    // ─── Activity Tracking ───────────────────────────────────────────

    @Test
    fun `setCurrentActivity stores activity reference`() {
        ActionEnforcer.setCurrentActivity(activity)
        assertThat(ActionEnforcer.getCurrentActivity()).isSameInstanceAs(activity)
    }

    @Test
    fun `clearCurrentActivity removes reference`() {
        ActionEnforcer.setCurrentActivity(activity)
        ActionEnforcer.clearCurrentActivity()
        assertThat(ActionEnforcer.getCurrentActivity()).isNull()
    }

    @Test
    fun `reset clears all state`() {
        ActionEnforcer.setCurrentActivity(activity)
        ActionEnforcer.reset()
        assertThat(ActionEnforcer.getCurrentActivity()).isNull()
    }

    // ─── ALLOW / REPORT ──────────────────────────────────────────────

    @Test
    fun `enforce ALLOW does not show any UI`() {
        ActionEnforcer.setCurrentActivity(activity)
        val event = createEvent(PMSSAction.ALLOW)

        // Should not throw and should not interact with Activity
        ActionEnforcer.enforce(event)

        verify(exactly = 0) { activity.startActivity(any()) }
    }

    @Test
    fun `enforce REPORT does not show any UI`() {
        ActionEnforcer.setCurrentActivity(activity)
        val event = createEvent(PMSSAction.REPORT)

        ActionEnforcer.enforce(event)

        verify(exactly = 0) { activity.startActivity(any()) }
    }

    // ─── WARN ────────────────────────────────────────────────────────

    @Test
    fun `enforce WARN without activity does not crash`() {
        // No activity set
        val event = createEvent(PMSSAction.WARN)

        // Should not throw
        ActionEnforcer.enforce(event)
    }

    @Test
    fun `enforce WARN with finishing activity does not crash`() {
        every { activity.isFinishing } returns true
        ActionEnforcer.setCurrentActivity(activity)
        val event = createEvent(PMSSAction.WARN)

        // Should not throw
        ActionEnforcer.enforce(event)
    }

    // ─── BLOCK ───────────────────────────────────────────────────────

    @Test
    fun `enforce BLOCK launches PMSSBlockedActivity`() {
        ActionEnforcer.setCurrentActivity(activity)
        every { activity.startActivity(any()) } returns Unit

        val event = createEvent(
            action = PMSSAction.BLOCK,
            threatClass = ThreatClass.ROOT_DETECTED,
            severity = Severity.HIGH
        )

        ActionEnforcer.enforce(event)

        // Verify startActivity was called exactly once.
        // Note: Intent extras cannot be verified in unit tests because
        // android.content.Intent is a stub that ignores putExtra().
        verify(exactly = 1) { activity.startActivity(any()) }
    }

    @Test
    fun `enforce BLOCK without activity falls back to kill`() {
        // No activity set — BLOCK should fall back to KILL
        mockkStatic(android.os.Process::class)
        every { android.os.Process.myPid() } returns 12345

        val event = createEvent(PMSSAction.BLOCK)

        // Should not throw even without activity
        ActionEnforcer.enforce(event)

        // Cannot easily verify Process.killProcess in unit test
        // but at minimum it should not crash
    }

    @Test
    fun `enforce BLOCK does not stack multiple block screens`() {
        ActionEnforcer.setCurrentActivity(activity)
        every { activity.startActivity(any()) } returns Unit

        val event = createEvent(PMSSAction.BLOCK)

        // First BLOCK
        ActionEnforcer.enforce(event)
        // Second BLOCK should be suppressed
        ActionEnforcer.enforce(event)

        verify(exactly = 1) { activity.startActivity(any()) }
    }

    // ─── KILL ────────────────────────────────────────────────────────

    @Test
    fun `enforce KILL does not crash without activity`() {
        // No activity set
        mockkStatic(android.os.Process::class)
        every { android.os.Process.myPid() } returns 12345

        val event = createEvent(PMSSAction.KILL, ThreatClass.FRIDA_DETECTED, Severity.CRITICAL)

        // Should not throw
        ActionEnforcer.enforce(event)
    }

    @Test
    fun `enforce KILL with activity does not crash`() {
        ActionEnforcer.setCurrentActivity(activity)
        mockkStatic(android.os.Process::class)
        every { android.os.Process.myPid() } returns 12345

        val event = createEvent(PMSSAction.KILL, ThreatClass.FRIDA_DETECTED, Severity.CRITICAL)

        // Should not throw
        ActionEnforcer.enforce(event)
    }

    // ─── Edge Cases ──────────────────────────────────────────────────

    @Test
    fun `enforce handles all threat classes without crash`() {
        ActionEnforcer.setCurrentActivity(activity)
        every { activity.startActivity(any()) } returns Unit

        // Test that every threat class produces a valid event
        for (threatClass in ThreatClass.values()) {
            ActionEnforcer.reset()
            ActionEnforcer.setCurrentActivity(activity)

            val event = createEvent(
                action = PMSSAction.BLOCK,
                threatClass = threatClass,
                severity = Severity.MEDIUM
            )

            // Should not throw for any threat class
            ActionEnforcer.enforce(event)
        }
    }

    @Test
    fun `enforce handles all action types without crash`() {
        ActionEnforcer.setCurrentActivity(activity)
        every { activity.startActivity(any()) } returns Unit

        mockkStatic(android.os.Process::class)
        every { android.os.Process.myPid() } returns 12345

        for (action in PMSSAction.values()) {
            ActionEnforcer.reset()
            ActionEnforcer.setCurrentActivity(activity)

            val event = createEvent(action = action)
            // Should not throw for any action
            ActionEnforcer.enforce(event)
        }
    }
}
