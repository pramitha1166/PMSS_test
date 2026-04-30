/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.overlayshield

import android.app.Activity
import android.content.Context
import android.view.Window
import android.view.WindowManager
import lk.paymedia.pmss.core.PMSSConfig
import lk.paymedia.pmss.core.PMSSModuleType
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [OverlayShieldModule].
 *
 * Tests module lifecycle, detector initialization, and configuration
 * handling. Note that threat reporting tests require integration with
 * the full PMSS SDK and are covered by integration tests.
 */
class OverlayShieldModuleTest {

    private lateinit var context: Context
    private lateinit var pmssConfig: PMSSConfig

    @Before
    fun setUp() {
        context = mockk(relaxed = true) {
            every { applicationContext } returns this
        }

        pmssConfig = PMSSConfig(
            appId = "com.test.app",
            apiKey = "test_api_key",
            configUrl = "https://config.test.com/v1",
            modules = setOf(PMSSModuleType.OVERLAYSHIELD)
        )
    }

    @Test
    fun `moduleType is OVERLAYSHIELD`() {
        val module = OverlayShieldModule()

        assertThat(module.moduleType).isEqualTo(PMSSModuleType.OVERLAYSHIELD)
    }

    @Test
    fun `isRunning returns false before start`() {
        val module = OverlayShieldModule()

        assertThat(module.isRunning()).isFalse()
    }

    @Test
    fun `initialize creates detectors based on config`() {
        val config = OverlayShieldConfig(
            enableOverlayDetection = true,
            enableAccessibilityDetection = true,
            enableTapjackingProtection = true,
            enableScreenRecordingDetection = true,
            enableKeyboardDetection = true
        )
        val module = OverlayShieldModule(config)

        module.initialize(context, pmssConfig)

        // TapjackingDetector is exposed via getter
        assertThat(module.tapjackingDetector).isNotNull()
    }

    @Test
    fun `initialize skips disabled detectors`() {
        val config = OverlayShieldConfig(
            enableOverlayDetection = false,
            enableAccessibilityDetection = false,
            enableTapjackingProtection = false,
            enableScreenRecordingDetection = false,
            enableKeyboardDetection = false
        )
        val module = OverlayShieldModule(config)

        module.initialize(context, pmssConfig)

        assertThat(module.tapjackingDetector).isNull()
    }

    @Test
    fun `start sets running to true`() {
        val module = OverlayShieldModule()
        module.initialize(context, pmssConfig)

        module.start()

        assertThat(module.isRunning()).isTrue()
    }

    @Test
    fun `stop sets running to false`() {
        val module = OverlayShieldModule()
        module.initialize(context, pmssConfig)
        module.start()

        module.stop()

        assertThat(module.isRunning()).isFalse()
    }

    @Test
    fun `start is idempotent`() {
        val module = OverlayShieldModule()
        module.initialize(context, pmssConfig)

        module.start()
        module.start() // Second call should not throw

        assertThat(module.isRunning()).isTrue()
    }

    @Test
    fun `stop is idempotent`() {
        val module = OverlayShieldModule()
        module.initialize(context, pmssConfig)

        module.stop() // Stop without start should not throw

        assertThat(module.isRunning()).isFalse()
    }

    @Test
    fun `getConfig returns module configuration`() {
        val config = OverlayShieldConfig(
            enableTapjackingProtection = false,
            detectionIntervalMs = 5000L
        )
        val module = OverlayShieldModule(config)

        val result = module.getConfig()

        assertThat(result.enableTapjackingProtection).isFalse()
        assertThat(result.detectionIntervalMs).isEqualTo(5000L)
    }

    @Test
    fun `onResume does nothing when not running`() {
        val module = OverlayShieldModule()
        module.initialize(context, pmssConfig)

        val activity = mockk<Activity>(relaxed = true)

        // Should not throw when not running
        module.onResume(activity)
    }

    @Test
    fun `onPause does nothing when not running`() {
        val module = OverlayShieldModule()
        module.initialize(context, pmssConfig)

        val activity = mockk<Activity>(relaxed = true)

        // Should not throw when not running
        module.onPause(activity)
    }

    @Test
    fun `onDestroy removes secure flags`() {
        val module = OverlayShieldModule()
        module.initialize(context, pmssConfig)

        val window = mockk<Window>(relaxed = true)
        val layoutParams = WindowManager.LayoutParams().apply {
            flags = WindowManager.LayoutParams.FLAG_SECURE
        }
        every { window.attributes } returns layoutParams

        val activity = mockk<Activity>(relaxed = true) {
            every { this@mockk.window } returns window
        }

        module.onDestroy(activity)

        verify { window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE) }
    }

    @Test
    fun `module uses default config when none provided`() {
        val module = OverlayShieldModule()

        val config = module.getConfig()

        assertThat(config.enableTapjackingProtection).isTrue()
        assertThat(config.enableScreenRecordingDetection).isTrue()
        assertThat(config.enableOverlayDetection).isTrue()
        assertThat(config.enableAccessibilityDetection).isTrue()
        assertThat(config.enableKeyboardDetection).isTrue()
        assertThat(config.detectionIntervalMs).isEqualTo(
            OverlayShieldConfig.DEFAULT_DETECTION_INTERVAL_MS
        )
    }

    @Test
    fun `module preserves custom trusted packages in config`() {
        val config = OverlayShieldConfig.Builder()
            .addTrustedAccessibilityPackage("com.custom.a11y")
            .addTrustedKeyboardPackage("com.custom.keyboard")
            .build()
        val module = OverlayShieldModule(config)

        val moduleConfig = module.getConfig()

        assertThat(moduleConfig.trustedAccessibilityPackages).contains("com.custom.a11y")
        assertThat(moduleConfig.trustedKeyboardPackages).contains("com.custom.keyboard")
    }

    @Test
    fun `tapjackingDetector is accessible after initialization with tapjacking enabled`() {
        val config = OverlayShieldConfig(enableTapjackingProtection = true)
        val module = OverlayShieldModule(config)

        module.initialize(context, pmssConfig)

        assertThat(module.tapjackingDetector).isNotNull()
    }

    @Test
    fun `tapjackingDetector is null when tapjacking protection disabled`() {
        val config = OverlayShieldConfig(enableTapjackingProtection = false)
        val module = OverlayShieldModule(config)

        module.initialize(context, pmssConfig)

        assertThat(module.tapjackingDetector).isNull()
    }
}
