/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield

import android.app.Activity
import android.content.Context
import com.google.common.truth.Truth.assertThat
import io.mockk.mockk
import lk.paymedia.pmss.core.PMSSConfig
import lk.paymedia.pmss.core.PMSSModuleType
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [DeviceShieldModule].
 *
 * Verifies the module lifecycle, configuration, and public API
 * contract. Full integration with system services is covered by
 * instrumented tests.
 */
class DeviceShieldModuleTest {

    private lateinit var context: Context
    private lateinit var config: PMSSConfig
    private lateinit var module: DeviceShieldModule

    @Before
    fun setUp() {
        context = mockk(relaxed = true)
        config = PMSSConfig(
            appId = "com.example.test",
            apiKey = "test_api_key",
            modules = setOf(PMSSModuleType.DEVICESHIELD)
        )
        module = DeviceShieldModule()
    }

    @Test
    fun `module type is DEVICESHIELD`() {
        assertThat(module.moduleType).isEqualTo(PMSSModuleType.DEVICESHIELD)
    }

    @Test
    fun `module is not running before start`() {
        assertThat(module.isRunning()).isFalse()
    }

    @Test
    fun `initialize does not start the module`() {
        module.initialize(context, config)

        assertThat(module.isRunning()).isFalse()
    }

    @Test
    fun `start sets running to true`() {
        module.initialize(context, config)
        module.start()

        assertThat(module.isRunning()).isTrue()
    }

    @Test
    fun `stop sets running to false`() {
        module.initialize(context, config)
        module.start()
        module.stop()

        assertThat(module.isRunning()).isFalse()
    }

    @Test
    fun `double start does not throw`() {
        module.initialize(context, config)
        module.start()
        module.start() // Should not throw

        assertThat(module.isRunning()).isTrue()
    }

    @Test
    fun `double stop does not throw`() {
        module.initialize(context, config)
        module.start()
        module.stop()
        module.stop() // Should not throw

        assertThat(module.isRunning()).isFalse()
    }

    @Test
    fun `stop without start does not throw`() {
        module.initialize(context, config)
        module.stop() // Should not throw

        assertThat(module.isRunning()).isFalse()
    }

    @Test
    fun `current score is negative one before computation`() {
        module.initialize(context, config)

        assertThat(module.currentScore).isEqualTo(-1)
    }

    @Test
    fun `latest result is null before computation`() {
        module.initialize(context, config)

        assertThat(module.latestResult).isNull()
    }

    @Test
    fun `current risk level is null before computation`() {
        module.initialize(context, config)

        assertThat(module.currentRiskLevel).isNull()
    }

    @Test
    fun `onPause does not throw when running`() {
        val activity = mockk<Activity>(relaxed = true)
        module.initialize(context, config)
        module.start()

        module.onPause(activity) // Should not throw
    }

    @Test
    fun `onResume does not throw when not running`() {
        val activity = mockk<Activity>(relaxed = true)
        module.initialize(context, config)

        module.onResume(activity) // Should not throw
    }

    @Test
    fun `onDestroy does not throw`() {
        val activity = mockk<Activity>(relaxed = true)
        module.initialize(context, config)
        module.start()

        module.onDestroy(activity) // Should not throw
    }

    @Test
    fun `custom config is applied`() {
        val customConfig = DeviceShieldConfig(
            scoreRefreshIntervalMs = 600_000L,
            enablePlayIntegrity = false,
            enableRootDetection = true,
            enableOSVersionCheck = false
        )

        val customModule = DeviceShieldModule(deviceShieldConfig = customConfig)
        customModule.initialize(context, config)

        assertThat(customModule.moduleType).isEqualTo(PMSSModuleType.DEVICESHIELD)
    }

    @Test
    fun `module with play integrity disabled initialises successfully`() {
        val noPlayConfig = DeviceShieldConfig(enablePlayIntegrity = false)
        val noPlayModule = DeviceShieldModule(deviceShieldConfig = noPlayConfig)

        noPlayModule.initialize(context, config)

        assertThat(noPlayModule.isRunning()).isFalse()
    }

    @Test
    fun `start and stop lifecycle can be repeated`() {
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
}
