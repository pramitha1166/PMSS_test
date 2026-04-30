/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.ratshield

import android.app.Activity
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.res.AssetManager
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.unmockkAll
import io.mockk.verify
import lk.paymedia.pmss.core.PMSS
import lk.paymedia.pmss.core.PMSSConfig
import lk.paymedia.pmss.core.PMSSModuleType
import lk.paymedia.pmss.core.event.EventReporter
import lk.paymedia.pmss.core.models.ThreatEvent
import lk.paymedia.pmss.core.policy.PolicyEngine
import org.junit.After
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayInputStream

/**
 * Unit tests for [RATShieldModule].
 *
 * Tests verify module lifecycle (initialize, start, stop),
 * module type identity, and interaction with core services.
 * Full detection integration tests require instrumented tests
 * with real Android APIs.
 */
class RATShieldModuleTest {

    private lateinit var context: Context
    private lateinit var sdkConfig: PMSSConfig
    private lateinit var policyEngine: PolicyEngine
    private lateinit var eventReporter: EventReporter
    private lateinit var assetManager: AssetManager
    private lateinit var module: RATShieldModule

    @Before
    fun setUp() {
        context = mockk(relaxed = true)
        assetManager = mockk(relaxed = true)
        policyEngine = mockk(relaxed = true)
        eventReporter = mockk(relaxed = true)

        val appInfo = ApplicationInfo().apply {
            nativeLibraryDir = "/data/app/lib"
            dataDir = "/data/data/com.test.app"
        }

        every { context.applicationContext } returns context
        every { context.packageName } returns "com.test.bankapp"
        every { context.assets } returns assetManager
        every { context.applicationInfo } returns appInfo

        // Mock the asset file read
        val emptyJson = "[]"
        every { assetManager.open("rat_signatures.json") } returns
            ByteArrayInputStream(emptyJson.toByteArray())

        sdkConfig = PMSSConfig(
            appId = "test-app",
            apiKey = "test-key",
            modules = setOf(PMSSModuleType.RATSHIELD)
        )

        // Mock PMSS singleton
        mockkObject(PMSS)
        every { PMSS.getPolicyEngine() } returns policyEngine
        every { PMSS.getEventReporter() } returns eventReporter
        every { PMSS.getSessionHash() } returns "test-session-hash"

        module = RATShieldModule()
    }

    @After
    fun tearDown() {
        if (module.isRunning()) {
            module.stop()
        }
        unmockkAll()
    }

    // ── Module Type ──────────────────────────────────────────────────

    @Test
    fun `moduleType is RATSHIELD`() {
        assertThat(module.moduleType).isEqualTo(PMSSModuleType.RATSHIELD)
    }

    // ── Lifecycle ────────────────────────────────────────────────────

    @Test
    fun `isRunning returns false before start`() {
        assertThat(module.isRunning()).isFalse()
    }

    @Test
    fun `isRunning returns true after start`() {
        module.initialize(context, sdkConfig)
        module.start()
        assertThat(module.isRunning()).isTrue()
    }

    @Test
    fun `isRunning returns false after stop`() {
        module.initialize(context, sdkConfig)
        module.start()
        module.stop()
        assertThat(module.isRunning()).isFalse()
    }

    @Test
    fun `start is idempotent`() {
        module.initialize(context, sdkConfig)
        module.start()
        module.start() // Should not throw
        assertThat(module.isRunning()).isTrue()
    }

    @Test
    fun `stop when not started does nothing`() {
        module.initialize(context, sdkConfig)
        module.stop() // Should not throw
        assertThat(module.isRunning()).isFalse()
    }

    // ── Initialization ───────────────────────────────────────────────

    @Test
    fun `initialize loads signature database`() {
        module.initialize(context, sdkConfig)
        val db = module.getSignatureDatabase()
        assertThat(db).isNotNull()
        // Built-in fallback should be loaded
        assertThat(db.size).isGreaterThan(0)
    }

    @Test
    fun `initialize with custom config`() {
        val customConfig = RATShieldConfig(
            enableC2Monitoring = false,
            enablePermissionScanning = false,
            c2ScanIntervalMs = 30_000L,
            trustedRemoteDesktopPackages = setOf("com.anydesk.anydeskandroid")
        )
        val customModule = RATShieldModule(customConfig)
        customModule.initialize(context, sdkConfig)
        assertThat(customModule.moduleType).isEqualTo(PMSSModuleType.RATSHIELD)
    }

    // ── Activity Lifecycle ───────────────────────────────────────────

    @Test
    fun `onPause does not throw`() {
        module.initialize(context, sdkConfig)
        module.start()
        val activity = mockk<Activity>(relaxed = true)
        module.onPause(activity) // Should not throw
    }

    @Test
    fun `onResume does not throw when not running`() {
        module.initialize(context, sdkConfig)
        val activity = mockk<Activity>(relaxed = true)
        module.onResume(activity) // Should not throw since not running
    }

    @Test
    fun `onDestroy does not throw`() {
        module.initialize(context, sdkConfig)
        module.start()
        val activity = mockk<Activity>(relaxed = true)
        module.onDestroy(activity) // Should not throw
    }

    // ── Config Validation ────────────────────────────────────────────

    @Test
    fun `RATShieldConfig default values are valid`() {
        val config = RATShieldConfig()
        assertThat(config.enableC2Monitoring).isTrue()
        assertThat(config.enableKnownRATDetection).isTrue()
        assertThat(config.enableAccessibilityGuard).isTrue()
        assertThat(config.enableProcessInjectionMonitor).isTrue()
        assertThat(config.enableRemoteDesktopDetection).isTrue()
        assertThat(config.enableDeviceAdminDetection).isTrue()
        assertThat(config.enablePermissionScanning).isTrue()
        assertThat(config.trustedRemoteDesktopPackages).isEmpty()
        assertThat(config.signatureDbVersion).isEqualTo(1)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `RATShieldConfig rejects too small c2ScanIntervalMs`() {
        RATShieldConfig(c2ScanIntervalMs = 1_000L)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `RATShieldConfig rejects too small periodicScanIntervalMs`() {
        RATShieldConfig(periodicScanIntervalMs = 1_000L)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `RATShieldConfig rejects signatureDbVersion less than 1`() {
        RATShieldConfig(signatureDbVersion = 0)
    }

    @Test
    fun `RATShieldConfig accepts valid custom values`() {
        val config = RATShieldConfig(
            signatureDbVersion = 5,
            enableC2Monitoring = false,
            c2ScanIntervalMs = 120_000L,
            trustedRemoteDesktopPackages = setOf("com.trusted.rd"),
            enablePermissionScanning = false,
            periodicScanIntervalMs = 300_000L,
            hostAppPackageName = "com.mybank.app"
        )
        assertThat(config.signatureDbVersion).isEqualTo(5)
        assertThat(config.enableC2Monitoring).isFalse()
        assertThat(config.c2ScanIntervalMs).isEqualTo(120_000L)
        assertThat(config.trustedRemoteDesktopPackages).contains("com.trusted.rd")
        assertThat(config.hostAppPackageName).isEqualTo("com.mybank.app")
    }

    // ── Signature Database Access ────────────────────────────────────

    @Test
    fun `getSignatureDatabase returns initialized database`() {
        module.initialize(context, sdkConfig)
        val db = module.getSignatureDatabase()
        assertThat(db).isNotNull()
    }

    // ── PMSS Core Integration ────────────────────────────────────────

    @Test
    fun `module works when PMSS core is not initialized`() {
        every { PMSS.getPolicyEngine() } throws IllegalStateException("Not initialized")
        every { PMSS.getEventReporter() } throws IllegalStateException("Not initialized")

        val isolatedModule = RATShieldModule()
        isolatedModule.initialize(context, sdkConfig)
        // Should not crash
        assertThat(isolatedModule.moduleType).isEqualTo(PMSSModuleType.RATSHIELD)
    }
}
