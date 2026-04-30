/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.overlayshield

import android.app.Activity
import android.content.Context
import android.os.Build
import lk.paymedia.pmss.core.PMSS
import lk.paymedia.pmss.core.PMSSConfig
import lk.paymedia.pmss.core.PMSSModule
import lk.paymedia.pmss.core.PMSSModuleType
import lk.paymedia.pmss.core.models.PMSSAction
import lk.paymedia.pmss.core.models.Severity
import lk.paymedia.pmss.core.models.ThreatClass
import lk.paymedia.pmss.core.models.ThreatEvent
import lk.paymedia.pmss.core.security.DeviceFingerprint
import lk.paymedia.pmss.core.util.PMSSLogger
import lk.paymedia.pmss.overlayshield.detection.AccessibilityDetector
import lk.paymedia.pmss.overlayshield.detection.KeyboardDetector
import lk.paymedia.pmss.overlayshield.detection.OverlayDetector
import lk.paymedia.pmss.overlayshield.detection.ScreenRecordingDetector
import lk.paymedia.pmss.overlayshield.detection.TapjackingDetector
import lk.paymedia.pmss.overlayshield.protection.SecureWindowManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean

/**
 * OverlayShield module for the PMSS SDK.
 *
 * Detects and neutralises UI overlay attacks, accessibility service
 * abuse, tapjacking, screen recording, and custom keyboard threats.
 *
 * ## Architecture
 *
 * The module coordinates five specialised detectors:
 *
 * - [OverlayDetector]: Identifies foreign overlay windows.
 * - [AccessibilityDetector]: Flags abusive accessibility services.
 * - [TapjackingDetector]: Detects obscured touch events.
 * - [ScreenRecordingDetector]: Identifies screen capture sessions.
 * - [KeyboardDetector]: Detects non-system keyboards.
 *
 * ## Lifecycle
 *
 * 1. [initialize] creates all detectors with the module configuration.
 * 2. [start] begins periodic scanning and real-time monitoring.
 * 3. [onResume] activates activity-specific protections.
 * 4. [onPause] deactivates activity-specific protections.
 * 5. [stop] halts all monitoring.
 * 6. [onDestroy] cleans up activity-scoped resources.
 *
 * Detected threats are evaluated against the policy engine and
 * reported via the event reporter.
 *
 * @param config Optional pre-built configuration. If `null`, default
 *     configuration is used.
 */
class OverlayShieldModule(
    private var config: OverlayShieldConfig = OverlayShieldConfig.default()
) : PMSSModule {

    override val moduleType: PMSSModuleType = PMSSModuleType.OVERLAYSHIELD

    private val running = AtomicBoolean(false)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    private lateinit var appContext: Context
    private lateinit var pmssConfig: PMSSConfig

    // Detectors - initialised in initialize()
    private var overlayDetector: OverlayDetector? = null
    private var accessibilityDetector: AccessibilityDetector? = null
    internal var tapjackingDetector: TapjackingDetector? = null
    private var screenRecordingDetector: ScreenRecordingDetector? = null
    private var keyboardDetector: KeyboardDetector? = null

    /**
     * Initializes the OverlayShield module.
     *
     * Creates all detector instances based on the module configuration.
     * Does not start detection -- call [start] to begin monitoring.
     *
     * @param context The application context.
     * @param config The SDK configuration.
     */
    override fun initialize(context: Context, config: PMSSConfig) {
        appContext = context.applicationContext
        pmssConfig = config

        // Create detectors based on module config
        if (this.config.enableOverlayDetection) {
            overlayDetector = OverlayDetector(appContext)
            PMSSLogger.d(TAG, "OverlayDetector initialized")
        }

        if (this.config.enableAccessibilityDetection) {
            accessibilityDetector = AccessibilityDetector(
                appContext,
                this.config.trustedAccessibilityPackages
            )
            PMSSLogger.d(TAG, "AccessibilityDetector initialized")
        }

        if (this.config.enableTapjackingProtection) {
            tapjackingDetector = TapjackingDetector()
            PMSSLogger.d(TAG, "TapjackingDetector initialized")
        }

        if (this.config.enableScreenRecordingDetection) {
            screenRecordingDetector = ScreenRecordingDetector(appContext)
            PMSSLogger.d(TAG, "ScreenRecordingDetector initialized")
        }

        if (this.config.enableKeyboardDetection) {
            keyboardDetector = KeyboardDetector(
                appContext,
                this.config.trustedKeyboardPackages
            )
            PMSSLogger.d(TAG, "KeyboardDetector initialized")
        }

        PMSSLogger.i(TAG, "OverlayShield module initialized")
    }

    /**
     * Starts all enabled detectors and begins periodic scanning.
     *
     * Launches a coroutine that periodically runs all enabled
     * detection checks at the configured interval.
     */
    override fun start() {
        if (!running.compareAndSet(false, true)) {
            PMSSLogger.w(TAG, "OverlayShield already running")
            return
        }

        // Start screen recording monitor with real-time display listener
        screenRecordingDetector?.startMonitoring { isRecording ->
            if (isRecording) {
                reportThreat(
                    threatClass = ThreatClass.SCREEN_RECORDING,
                    severity = Severity.MEDIUM,
                    offenderPkg = null
                )
            }
        }

        // Start periodic detection loop
        scope.launch {
            PMSSLogger.i(TAG, "OverlayShield periodic detection started " +
                "(interval=${config.detectionIntervalMs}ms)")

            while (isActive && running.get()) {
                runDetectionCycle()
                delay(config.detectionIntervalMs)
            }
        }

        PMSSLogger.i(TAG, "OverlayShield module started")
    }

    /**
     * Stops all detection monitoring.
     *
     * Halts the periodic scan loop and unregisters real-time
     * listeners. The module can be restarted with [start].
     */
    override fun stop() {
        if (!running.compareAndSet(true, false)) {
            PMSSLogger.w(TAG, "OverlayShield not running")
            return
        }

        scope.coroutineContext.cancelChildren()
        screenRecordingDetector?.stopMonitoring()
        tapjackingDetector?.clearAllListeners()

        PMSSLogger.i(TAG, "OverlayShield module stopped")
    }

    /**
     * Returns whether the module is currently running.
     *
     * @return `true` if detection is active.
     */
    override fun isRunning(): Boolean = running.get()

    /**
     * Called when the host activity resumes.
     *
     * Applies secure window flags if tapjacking protection is
     * enabled, and runs an immediate detection check.
     *
     * @param activity The resumed activity.
     */
    override fun onResume(activity: Activity) {
        if (!running.get()) return

        // Apply secure window flags for tapjacking/screenshot protection
        if (config.enableTapjackingProtection) {
            SecureWindowManager.applySecureFlags(activity)
        }

        // Run an immediate detection check on resume
        scope.launch {
            runDetectionCycle()
        }

        PMSSLogger.d(TAG, "onResume: protections applied to ${activity.javaClass.simpleName}")
    }

    /**
     * Called when the host activity pauses.
     *
     * @param activity The paused activity.
     */
    override fun onPause(activity: Activity) {
        // Protections remain active while paused; secure flags
        // stay on the window to prevent recent-apps screenshots
        PMSSLogger.d(TAG, "onPause: ${activity.javaClass.simpleName}")
    }

    /**
     * Called when the host activity is destroyed.
     *
     * Removes secure window flags and cleans up activity-scoped
     * resources.
     *
     * @param activity The destroyed activity.
     */
    override fun onDestroy(activity: Activity) {
        SecureWindowManager.removeSecureFlags(activity)
        PMSSLogger.d(TAG, "onDestroy: protections removed from ${activity.javaClass.simpleName}")
    }

    /**
     * Returns the current module configuration.
     *
     * @return The [OverlayShieldConfig].
     */
    fun getConfig(): OverlayShieldConfig = config

    /**
     * Executes a single detection cycle across all enabled detectors.
     *
     * Each detector runs its scan and any positive detections are
     * evaluated against the policy engine and reported.
     */
    internal suspend fun runDetectionCycle() {
        try {
            checkOverlays()
            checkAccessibilityServices()
            checkScreenRecording()
            checkKeyboards()
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Error in detection cycle", e)
        }
    }

    /**
     * Runs the overlay detector and reports any findings.
     */
    private fun checkOverlays() {
        val detector = overlayDetector ?: return

        try {
            val overlays = detector.detect()
            for (overlay in overlays) {
                reportThreat(
                    threatClass = ThreatClass.OVERLAY_DETECTED,
                    severity = Severity.HIGH,
                    offenderPkg = overlay.packageName
                )
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Overlay detection error", e)
        }
    }

    /**
     * Runs the accessibility detector and reports any findings.
     */
    private fun checkAccessibilityServices() {
        val detector = accessibilityDetector ?: return

        try {
            val result = detector.detect()
            if (result.hasDangerousServices) {
                for (service in result.flaggedServices) {
                    val severity = when (service.threatLevel) {
                        AccessibilityDetector.ThreatLevel.CRITICAL -> Severity.CRITICAL
                        AccessibilityDetector.ThreatLevel.HIGH -> Severity.HIGH
                        AccessibilityDetector.ThreatLevel.MEDIUM -> Severity.MEDIUM
                        AccessibilityDetector.ThreatLevel.LOW -> Severity.LOW
                        AccessibilityDetector.ThreatLevel.NONE -> Severity.INFO
                    }

                    reportThreat(
                        threatClass = ThreatClass.ACCESSIBILITY_ABUSE,
                        severity = severity,
                        offenderPkg = service.packageName
                    )
                }
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Accessibility detection error", e)
        }
    }

    /**
     * Runs the screen recording detector and reports any findings.
     */
    private fun checkScreenRecording() {
        val detector = screenRecordingDetector ?: return

        try {
            val result = detector.detect()
            if (result.isRecording) {
                // Report each detected recording app
                for (app in result.recordingAppsDetected) {
                    reportThreat(
                        threatClass = ThreatClass.SCREEN_RECORDING,
                        severity = Severity.MEDIUM,
                        offenderPkg = app
                    )
                }

                // If ADB recording or virtual displays with no specific app
                if (result.adbScreenRecordActive || (result.virtualDisplaysDetected.isNotEmpty()
                        && result.recordingAppsDetected.isEmpty())
                ) {
                    reportThreat(
                        threatClass = ThreatClass.SCREEN_RECORDING,
                        severity = Severity.MEDIUM,
                        offenderPkg = null
                    )
                }
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Screen recording detection error", e)
        }
    }

    /**
     * Runs the keyboard detector and reports any findings.
     */
    private fun checkKeyboards() {
        val detector = keyboardDetector ?: return

        try {
            val result = detector.detect()
            if (result.hasNonSystemKeyboard) {
                for (ime in result.detectedIMEs) {
                    val severity = if (ime.isCurrentlyActive) {
                        Severity.HIGH
                    } else {
                        Severity.LOW
                    }

                    reportThreat(
                        threatClass = ThreatClass.CUSTOM_KEYBOARD,
                        severity = severity,
                        offenderPkg = ime.packageName
                    )
                }
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Keyboard detection error", e)
        }
    }

    /**
     * Creates a [ThreatEvent], evaluates it against the policy engine,
     * and reports it via the event reporter.
     *
     * @param threatClass The type of threat detected.
     * @param severity The severity of the detection.
     * @param offenderPkg The package responsible, if known.
     */
    private fun reportThreat(
        threatClass: ThreatClass,
        severity: Severity,
        offenderPkg: String?
    ) {
        try {
            val policyEngine = PMSS.getPolicyEngine()
            val eventReporter = PMSS.getEventReporter()

            val decision = policyEngine.evaluate(moduleType, threatClass)
            val action = decision.action

            // If policy says ALLOW, do not report
            if (action == PMSSAction.ALLOW) {
                return
            }

            val deviceHash = DeviceFingerprint.generate(appContext)
            val sessionHash = PMSS.getSessionHash()
            val riskScore = policyEngine.sessionRiskScore

            val event = ThreatEvent(
                timestamp = java.time.Instant.now().toString(),
                appId = pmssConfig.appId,
                deviceHash = deviceHash,
                sessionHash = sessionHash,
                module = moduleType,
                threatClass = threatClass,
                severity = severity,
                actionTaken = action,
                osVersion = Build.VERSION.RELEASE,
                sdkVersion = lk.paymedia.pmss.core.BuildConfig.PMSS_SDK_VERSION,
                offenderPkg = offenderPkg,
                riskScore = riskScore.coerceIn(0, 100)
            )

            // Cooldown-suppressed events still flow through for local enforcement
            // (onThreat + ActionEnforcer) but skip backend transmission.
            eventReporter.report(event, shouldReport = decision.shouldReport)

            PMSSLogger.i(TAG, "Threat reported: $threatClass (severity=$severity, " +
                "action=$action, offender=$offenderPkg, reported=${decision.shouldReport})")
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to report threat: $threatClass", e)
        }
    }

    companion object {
        private const val TAG = "OverlayShield"
    }
}
