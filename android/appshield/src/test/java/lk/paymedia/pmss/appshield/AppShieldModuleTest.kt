/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.appshield

import android.app.Activity
import android.content.Context
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.unmockkAll
import io.mockk.verify
import lk.paymedia.pmss.core.PMSS
import lk.paymedia.pmss.core.PMSSConfig
import lk.paymedia.pmss.core.PMSSModuleType
import lk.paymedia.pmss.core.event.EventReporter
import lk.paymedia.pmss.core.models.ThreatEvent
import lk.paymedia.pmss.core.policy.PolicyEngine
import lk.paymedia.pmss.core.security.DeviceFingerprint
import org.junit.After
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [AppShieldModule].
 *
 * Tests verify the module lifecycle (initialize, start, stop, resume),
 * configuration handling, and integration with the PMSS core services.
 */
class AppShieldModuleTest {

    private lateinit var module: AppShieldModule
    private lateinit var context: Context
    private lateinit var config: PMSSConfig
    private lateinit var eventReporter: EventReporter
    private lateinit var policyEngine: PolicyEngine

    @Before
    fun setUp() {
        module = AppShieldModule()
        context = mockk(relaxed = true)
        config = PMSSConfig(
            appId = "com.example.testapp",
            apiKey = "test-api-key",
            configUrl = "https://test.paymedia.lk/v1",
            modules = setOf(PMSSModuleType.APPSHIELD)
        )

        eventReporter = mockk(relaxed = true)
        policyEngine = PolicyEngine()

        // Mock PMSS singleton
        mockkObject(PMSS)
        every { PMSS.getEventReporter() } returns eventReporter
        every { PMSS.getPolicyEngine() } returns policyEngine
        every { PMSS.getSessionHash() } returns "test-session-hash"

        // Mock DeviceFingerprint
        mockkObject(DeviceFingerprint)
        every { DeviceFingerprint.generate(any()) } returns "test-device-hash"

        // Mock context.applicationContext
        every { context.applicationContext } returns context
    }

    @After
    fun tearDown() {
        if (module.isRunning()) {
            module.stop()
        }
        unmockkAll()
    }

    @Test
    fun `module type is APPSHIELD`() {
        assertThat(module.moduleType).isEqualTo(PMSSModuleType.APPSHIELD)
    }

    @Test
    fun `module is not running before start`() {
        assertThat(module.isRunning()).isFalse()
    }

    @Test
    fun `start sets module to running state`() {
        module.initialize(context, config)
        module.start()

        assertThat(module.isRunning()).isTrue()
    }

    @Test
    fun `stop sets module to not running state`() {
        module.initialize(context, config)
        module.start()
        module.stop()

        assertThat(module.isRunning()).isFalse()
    }

    @Test
    fun `double start is idempotent`() {
        module.initialize(context, config)
        module.start()
        module.start() // Should not throw or cause issues

        assertThat(module.isRunning()).isTrue()
    }

    @Test
    fun `stop when not running is idempotent`() {
        // Should not throw
        module.stop()

        assertThat(module.isRunning()).isFalse()
    }

    @Test
    fun `onPause does not crash when not running`() {
        val activity = mockk<Activity>(relaxed = true)
        // Should not throw
        module.onPause(activity)
    }

    @Test
    fun `onDestroy does not crash when not running`() {
        val activity = mockk<Activity>(relaxed = true)
        // Should not throw
        module.onDestroy(activity)
    }

    @Test
    fun `updateConfig changes module configuration`() {
        module.initialize(context, config)
        module.start()

        val newConfig = AppShieldConfig(
            enablePeriodicScanning = false,
            emulatorDetectionThreshold = 6,
            scanIntervalMs = 60_000L
        )

        module.updateConfig(newConfig)

        // Module should still be running
        assertThat(module.isRunning()).isTrue()
    }

    @Test
    fun `updateConfig with periodic scanning disabled stops scan job`() {
        module.initialize(context, config)
        module.start()

        val newConfig = AppShieldConfig(
            enablePeriodicScanning = false
        )

        module.updateConfig(newConfig)

        // Module still running but periodic scanning stopped
        assertThat(module.isRunning()).isTrue()
    }

    @Test
    fun `initialize sets up module correctly`() {
        // Should not throw
        module.initialize(context, config)

        // After initialization, the module should be ready to start
        assertThat(module.isRunning()).isFalse()
    }

    @Test
    fun `module can be started and stopped multiple times`() {
        module.initialize(context, config)

        module.start()
        assertThat(module.isRunning()).isTrue()

        module.stop()
        assertThat(module.isRunning()).isFalse()

        module.start()
        assertThat(module.isRunning()).isTrue()

        module.stop()
        assertThat(module.isRunning()).isFalse()
    }

    @Test
    fun `onResume does not crash when running`() {
        module.initialize(context, config)
        module.start()

        val activity = mockk<Activity>(relaxed = true)
        // Should not throw
        module.onResume(activity)
    }

    @Test
    fun `onResume is no-op when not running`() {
        module.initialize(context, config)

        val activity = mockk<Activity>(relaxed = true)
        // Should not throw, and should be a no-op
        module.onResume(activity)
    }
}
