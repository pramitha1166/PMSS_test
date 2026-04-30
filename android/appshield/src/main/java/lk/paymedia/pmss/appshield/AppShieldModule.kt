/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.appshield

import android.app.Activity
import android.content.Context
import android.os.Build
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import lk.paymedia.pmss.appshield.detection.DebuggerDetector
import lk.paymedia.pmss.appshield.detection.EmulatorDetector
import lk.paymedia.pmss.appshield.detection.FridaDetector
import lk.paymedia.pmss.appshield.detection.RepackagingDetector
import lk.paymedia.pmss.appshield.detection.TamperDetector
import lk.paymedia.pmss.appshield.detection.VirtualSpaceDetector
import lk.paymedia.pmss.appshield.detection.XposedDetector
import lk.paymedia.pmss.appshield.protection.StringEncryptor
import lk.paymedia.pmss.core.PMSS
import lk.paymedia.pmss.core.PMSSConfig
import lk.paymedia.pmss.core.PMSSModule
import lk.paymedia.pmss.core.PMSSModuleType
import lk.paymedia.pmss.core.event.EventReporter
import lk.paymedia.pmss.core.models.PMSSAction
import lk.paymedia.pmss.core.models.Severity
import lk.paymedia.pmss.core.models.ThreatClass
import lk.paymedia.pmss.core.models.ThreatEvent
import lk.paymedia.pmss.core.policy.PolicyEngine
import lk.paymedia.pmss.core.security.DeviceFingerprint
import lk.paymedia.pmss.core.util.PMSSLogger
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.atomic.AtomicBoolean

/**
 * AppShield module implementation -- the foundational app hardening layer.
 *
 * Detects reverse engineering tools, hooking frameworks, debuggers,
 * emulators, and repackaging attempts. Reports threats through the
 * PMSS event pipeline and enforces policy-driven actions.
 *
 * ## Lifecycle
 *
 * 1. [initialize] -- Runs all detection checks immediately and
 *    initializes the [StringEncryptor].
 * 2. [start] -- Begins periodic background scanning (if enabled).
 * 3. [onResume] -- Triggers an immediate re-check when the host
 *    activity resumes.
 * 4. [stop] -- Halts periodic scanning.
 *
 * ## Detection Engines
 *
 * | Engine                | Threat Class             | Default Severity |
 * |-----------------------|--------------------------|------------------|
 * | [FridaDetector]       | `FRIDA_DETECTED`         | CRITICAL         |
 * | [XposedDetector]      | `XPOSED_DETECTED`        | CRITICAL         |
 * | [DebuggerDetector]    | `DEBUGGER_ATTACHED`      | HIGH             |
 * | [EmulatorDetector]    | `EMULATOR_DETECTED`      | MEDIUM           |
 * | [RepackagingDetector] | `APP_SIGNATURE_MISMATCH` | HIGH             |
 * | [TamperDetector]      | `BINARY_TAMPERED`        | CRITICAL         |
 * | [VirtualSpaceDetector]| `VIRTUAL_SPACE_DETECTED` | HIGH             |
 *
 * ## Thread Safety
 *
 * All public methods are thread-safe. Detection checks run on a
 * background coroutine dispatcher.
 *
 * @see AppShieldConfig for module configuration options.
 */
class AppShieldModule : PMSSModule {

    override val moduleType: PMSSModuleType = PMSSModuleType.APPSHIELD

    private val running = AtomicBoolean(false)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var periodicScanJob: Job? = null

    private lateinit var appContext: Context
    private lateinit var sdkConfig: PMSSConfig
    private var shieldConfig = AppShieldConfig()

    private lateinit var eventReporter: EventReporter
    private lateinit var policyEngine: PolicyEngine

    /**
     * Initializes the AppShield module.
     *
     * Performs the following in order:
     * 1. Stores references to context, config, and core services.
     * 2. Loads module-specific configuration ([AppShieldConfig]).
     * 3. Initializes the [StringEncryptor] with the app certificate.
     * 4. Runs an initial detection scan.
     *
     * @param context Application [Context].
     * @param config SDK [PMSSConfig].
     */
    override fun initialize(context: Context, config: PMSSConfig) {
        appContext = context.applicationContext
        sdkConfig = config

        // Load module-specific config
        shieldConfig = loadConfig()

        // Obtain core services
        eventReporter = PMSS.getEventReporter()
        policyEngine = PMSS.getPolicyEngine()

        // Initialize string encryption
        try {
            StringEncryptor.initialize(appContext)
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "StringEncryptor initialization failed: ${e.message}")
            // Non-fatal: encryption is a supplementary feature
        }

        // Run initial detection scan
        scope.launch {
            runAllDetections()
        }

        PMSSLogger.i(TAG, "AppShield module initialized")
    }

    /**
     * Starts periodic background scanning.
     *
     * If [AppShieldConfig.enablePeriodicScanning] is enabled, starts
     * a coroutine that runs detection checks at the configured interval.
     */
    override fun start() {
        if (!running.compareAndSet(false, true)) {
            PMSSLogger.d(TAG, "AppShield already running")
            return
        }

        if (shieldConfig.enablePeriodicScanning) {
            periodicScanJob = scope.launch {
                while (isActive) {
                    delay(shieldConfig.scanIntervalMs)
                    runAllDetections()
                }
            }
            PMSSLogger.i(TAG, "Periodic scanning started (interval=${shieldConfig.scanIntervalMs}ms)")
        }

        PMSSLogger.i(TAG, "AppShield module started")
    }

    /**
     * Stops periodic background scanning.
     *
     * Detection results from in-flight checks are still delivered
     * but no new checks are initiated.
     */
    override fun stop() {
        if (!running.compareAndSet(true, false)) return

        periodicScanJob?.cancel()
        periodicScanJob = null
        scope.coroutineContext.cancelChildren()

        PMSSLogger.i(TAG, "AppShield module stopped")
    }

    /**
     * Returns whether the module is currently running.
     */
    override fun isRunning(): Boolean = running.get()

    /**
     * Called when the host activity resumes.
     *
     * Triggers an immediate detection re-check to catch any changes
     * that occurred while the activity was paused (e.g., a debugger
     * being attached while the app was in the background).
     *
     * @param activity The resumed [Activity].
     */
    override fun onResume(activity: Activity) {
        if (!running.get()) return

        scope.launch {
            PMSSLogger.d(TAG, "Re-check triggered on activity resume")
            runAllDetections()
        }
    }

    /**
     * Called when the host activity pauses. No special action needed.
     */
    override fun onPause(activity: Activity) {
        // No specific action on pause for AppShield
    }

    /**
     * Called when the host activity is destroyed. No special action needed.
     */
    override fun onDestroy(activity: Activity) {
        // No activity-scoped resources to release
    }

    /**
     * Runs all enabled detection engines and reports any findings.
     *
     * Each detector runs independently; a failure in one detector
     * does not prevent the others from executing. Results are
     * evaluated against the policy engine and reported through
     * the event pipeline.
     */
    internal suspend fun runAllDetections() {
        PMSSLogger.d(TAG, "Running detection scan...")

        if (shieldConfig.enableFridaDetection) {
            runFridaDetection()
        }
        if (shieldConfig.enableXposedDetection) {
            runXposedDetection()
        }
        if (shieldConfig.enableDebuggerDetection) {
            runDebuggerDetection()
        }
        if (shieldConfig.enableEmulatorDetection) {
            runEmulatorDetection()
        }
        if (shieldConfig.enableRepackagingDetection) {
            runRepackagingDetection()
        }
        if (shieldConfig.enableTamperDetection) {
            runTamperDetection()
        }
        if (shieldConfig.enableVirtualSpaceDetection) {
            runVirtualSpaceDetection()
        }

        PMSSLogger.d(TAG, "Detection scan complete")
    }

    /**
     * Runs Frida detection and reports results.
     */
    private fun runFridaDetection() {
        try {
            val result = FridaDetector.detect()
            if (result.detected) {
                val decision = policyEngine.evaluate(
                    PMSSModuleType.APPSHIELD,
                    ThreatClass.FRIDA_DETECTED
                )
                reportThreat(
                    threatClass = ThreatClass.FRIDA_DETECTED,
                    severity = Severity.CRITICAL,
                    action = decision.action,
                    details = result.signals.joinToString("; "),
                    shouldReport = decision.shouldReport
                )
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Frida detection failed", e)
        }
    }

    /**
     * Runs Xposed detection and reports results.
     */
    private fun runXposedDetection() {
        try {
            val result = XposedDetector.detect(appContext)
            if (result.detected) {
                val decision = policyEngine.evaluate(
                    PMSSModuleType.APPSHIELD,
                    ThreatClass.XPOSED_DETECTED
                )
                reportThreat(
                    threatClass = ThreatClass.XPOSED_DETECTED,
                    severity = Severity.CRITICAL,
                    action = decision.action,
                    details = result.signals.joinToString("; "),
                    shouldReport = decision.shouldReport
                )
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Xposed detection failed", e)
        }
    }

    /**
     * Runs debugger detection and reports results.
     */
    private fun runDebuggerDetection() {
        try {
            val result = DebuggerDetector.detect(appContext)
            if (result.detected) {
                val decision = policyEngine.evaluate(
                    PMSSModuleType.APPSHIELD,
                    ThreatClass.DEBUGGER_ATTACHED
                )
                reportThreat(
                    threatClass = ThreatClass.DEBUGGER_ATTACHED,
                    severity = Severity.HIGH,
                    action = decision.action,
                    details = result.signals.joinToString("; "),
                    shouldReport = decision.shouldReport
                )
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Debugger detection failed", e)
        }
    }

    /**
     * Runs emulator detection and reports results.
     */
    private fun runEmulatorDetection() {
        try {
            val result = EmulatorDetector.detect(
                appContext,
                threshold = shieldConfig.emulatorDetectionThreshold
            )
            if (result.detected) {
                val decision = policyEngine.evaluate(
                    PMSSModuleType.APPSHIELD,
                    ThreatClass.EMULATOR_DETECTED
                )
                reportThreat(
                    threatClass = ThreatClass.EMULATOR_DETECTED,
                    severity = Severity.MEDIUM,
                    action = decision.action,
                    details = result.signals.joinToString("; "),
                    shouldReport = decision.shouldReport
                )
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Emulator detection failed", e)
        }
    }

    /**
     * Runs repackaging detection and reports results.
     */
    private fun runRepackagingDetection() {
        try {
            val result = RepackagingDetector.detect(
                context = appContext,
                pinnedCertHash = shieldConfig.pinnedCertHash,
                expectedPackageName = shieldConfig.expectedPackageName
            )
            if (result.detected) {
                val decision = policyEngine.evaluate(
                    PMSSModuleType.APPSHIELD,
                    ThreatClass.APP_SIGNATURE_MISMATCH
                )
                reportThreat(
                    threatClass = ThreatClass.APP_SIGNATURE_MISMATCH,
                    severity = Severity.HIGH,
                    action = decision.action,
                    details = result.signals.joinToString("; "),
                    shouldReport = decision.shouldReport
                )
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Repackaging detection failed", e)
        }
    }

    /**
     * Runs tamper detection and reports results.
     */
    private fun runTamperDetection() {
        try {
            val result = TamperDetector.detect(
                context = appContext,
                expectedApkHash = shieldConfig.expectedApkHash,
                expectedDexHash = shieldConfig.expectedDexHash
            )
            if (result.detected) {
                val decision = policyEngine.evaluate(
                    PMSSModuleType.APPSHIELD,
                    ThreatClass.BINARY_TAMPERED
                )
                reportThreat(
                    threatClass = ThreatClass.BINARY_TAMPERED,
                    severity = Severity.CRITICAL,
                    action = decision.action,
                    details = result.signals.joinToString("; "),
                    shouldReport = decision.shouldReport
                )
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Tamper detection failed", e)
        }
    }

    /**
     * Runs virtual space / dual-app detection and reports results.
     *
     * Detects if the app is running inside a cloned environment
     * such as Parallel Space, Dual Space, VMOS, VirtualXposed, etc.
     */
    private fun runVirtualSpaceDetection() {
        try {
            val result = VirtualSpaceDetector.detect(appContext)
            if (result.detected) {
                val decision = policyEngine.evaluate(
                    PMSSModuleType.APPSHIELD,
                    ThreatClass.VIRTUAL_SPACE_DETECTED
                )
                reportThreat(
                    threatClass = ThreatClass.VIRTUAL_SPACE_DETECTED,
                    severity = Severity.HIGH,
                    action = decision.action,
                    details = result.signals.joinToString("; "),
                    offenderPkg = result.virtualSpaceApp,
                    shouldReport = decision.shouldReport
                )
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Virtual space detection failed", e)
        }
    }

    /**
     * Creates and reports a [ThreatEvent] through the event pipeline.
     *
     * @param threatClass The detected threat classification.
     * @param severity The threat severity level.
     * @param action The policy action determined by the [PolicyEngine].
     * @param details Human-readable description of the detection signals.
     * @param offenderPkg Optional offending package name.
     */
    private fun reportThreat(
        threatClass: ThreatClass,
        severity: Severity,
        action: PMSSAction,
        details: String,
        offenderPkg: String? = null,
        shouldReport: Boolean = true
    ) {
        val riskScore = policyEngine.sessionRiskScore

        val event = ThreatEvent(
            timestamp = generateIsoTimestamp(),
            appId = sdkConfig.appId,
            deviceHash = DeviceFingerprint.generate(appContext),
            sessionHash = PMSS.getSessionHash(),
            module = PMSSModuleType.APPSHIELD,
            threatClass = threatClass,
            severity = severity,
            actionTaken = action,
            osVersion = Build.VERSION.RELEASE,
            sdkVersion = lk.paymedia.pmss.core.BuildConfig.PMSS_SDK_VERSION,
            offenderPkg = offenderPkg,
            riskScore = riskScore
        )

        // Cooldown suppresses backend reporting but enforcement still runs
        // locally via EventReporter's callback + ActionEnforcer path.
        eventReporter.report(event, shouldReport = shouldReport)

        PMSSLogger.i(
            TAG,
            "Threat reported: ${threatClass.name} (severity=$severity, action=$action, " +
                "riskScore=$riskScore, reported=$shouldReport)"
        )
    }

    /**
     * Loads module-specific configuration from the SDK config.
     *
     * Reads the pinned certificate hash from [BuildConfig] if not
     * otherwise configured.
     *
     * @return [AppShieldConfig] with resolved settings.
     */
    private fun loadConfig(): AppShieldConfig {
        val pinnedHash = BuildConfig.PINNED_CERT_HASH.ifBlank { "" }
        return AppShieldConfig(
            pinnedCertHash = pinnedHash
        )
    }

    /**
     * Updates the module configuration at runtime.
     *
     * Allows changing detection thresholds and scan intervals without
     * restarting the module.
     *
     * @param config New [AppShieldConfig] to apply.
     */
    fun updateConfig(config: AppShieldConfig) {
        shieldConfig = config
        PMSSLogger.i(TAG, "AppShield config updated")

        // Restart periodic scanning if needed
        if (running.get()) {
            periodicScanJob?.cancel()
            if (config.enablePeriodicScanning) {
                periodicScanJob = scope.launch {
                    while (isActive) {
                        delay(config.scanIntervalMs)
                        runAllDetections()
                    }
                }
            }
        }
    }

    /**
     * Generates an ISO-8601 UTC timestamp string.
     *
     * Uses [SimpleDateFormat] for API 24+ compatibility instead of
     * `java.time` APIs which require API 26+.
     *
     * @return ISO-8601 formatted timestamp (e.g. `2025-06-15T08:30:00.000Z`).
     */
    private fun generateIsoTimestamp(): String {
        val sdf = SimpleDateFormat(ISO_8601_FORMAT, Locale.US)
        sdf.timeZone = TimeZone.getTimeZone("UTC")
        return sdf.format(Date())
    }

    companion object {
        private const val TAG = "AppShieldModule"

        /** ISO-8601 date format pattern with millisecond precision. */
        private const val ISO_8601_FORMAT = "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'"
    }
}
