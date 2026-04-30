/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.ratshield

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
import lk.paymedia.pmss.core.BuildConfig
import lk.paymedia.pmss.core.PMSSConfig
import lk.paymedia.pmss.core.PMSSModule
import lk.paymedia.pmss.core.PMSSModuleType
import lk.paymedia.pmss.core.config.SignatureUpdateHandler
import lk.paymedia.pmss.core.event.EventReporter
import lk.paymedia.pmss.core.models.PMSSAction
import lk.paymedia.pmss.core.models.Severity
import lk.paymedia.pmss.core.models.ThreatClass
import lk.paymedia.pmss.core.models.ThreatEvent
import lk.paymedia.pmss.core.policy.PolicyEngine
import lk.paymedia.pmss.core.security.DeviceFingerprint
import lk.paymedia.pmss.core.util.PMSSLogger
import lk.paymedia.pmss.ratshield.db.RATSignatureDatabase
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import lk.paymedia.pmss.ratshield.detection.AccessibilityRATGuard
import lk.paymedia.pmss.ratshield.detection.AccessibilityRATResult
import lk.paymedia.pmss.ratshield.detection.C2DetectionResult
import lk.paymedia.pmss.ratshield.detection.C2TrafficMonitor
import lk.paymedia.pmss.ratshield.detection.DeviceAdminDetector
import lk.paymedia.pmss.ratshield.detection.DeviceAdminDetectionResult
import lk.paymedia.pmss.ratshield.detection.KnownRATDetector
import lk.paymedia.pmss.ratshield.detection.KnownRATDetectionResult
import lk.paymedia.pmss.ratshield.detection.ProcessInjectionMonitor
import lk.paymedia.pmss.ratshield.detection.ProcessInjectionResult
import lk.paymedia.pmss.ratshield.detection.RemoteDesktopDetector
import lk.paymedia.pmss.ratshield.detection.RemoteDesktopDetectionResult
import lk.paymedia.pmss.ratshield.detection.NotificationListenerDetector
import lk.paymedia.pmss.ratshield.detection.NotificationListenerResult
import lk.paymedia.pmss.ratshield.detection.SuspiciousPermissionDetector
import lk.paymedia.pmss.ratshield.detection.SuspiciousPermissionResult
import java.util.concurrent.atomic.AtomicBoolean

/**
 * RATShield module for the PMSS SDK.
 *
 * Detects Remote Access Trojans, Command & Control traffic, known RAT
 * family signatures, remote desktop tool abuse, device administrator
 * abuse, suspicious accessibility service patterns, and suspicious
 * permission profiles.
 *
 * ## Initialisation
 *
 * The module is registered with the PMSS SDK via [PMSS.registerModule]:
 *
 * ```kotlin
 * PMSS.registerModule(RATShieldModule())
 * ```
 *
 * ## Lifecycle
 *
 * 1. [initialize] -- Loads the RAT signature database, creates all
 *    sub-detectors, and prepares internal state.
 * 2. [start] -- Runs an initial comprehensive scan, then starts
 *    periodic monitoring for C2 traffic and other threats.
 * 3. [onResume] -- Triggers a focused scan for remote desktop and
 *    accessibility threats when the protected activity comes to
 *    the foreground.
 * 4. [stop] -- Cancels all periodic monitoring jobs.
 * 5. [onDestroy] -- Releases activity-scoped resources.
 *
 * ## Sub-Detectors
 *
 * - [KnownRATDetector] -- Matches installed packages against a
 *   local signature database of known RAT families.
 * - [AccessibilityRATGuard] -- Inspects enabled accessibility
 *   services for RAT-specific abuse patterns.
 * - [C2TrafficMonitor] -- Parses `/proc/net/tcp` for suspicious
 *   network connections to known C2 infrastructure.
 * - [ProcessInjectionMonitor] -- Scans `/proc/self/maps` for
 *   injected shared libraries.
 * - [RemoteDesktopDetector] -- Detects running remote desktop
 *   tools that could be abused during banking sessions.
 * - [DeviceAdminDetector] -- Flags suspicious device admin grants
 *   from unknown packages.
 * - [SuspiciousPermissionDetector] -- Scores permission profiles
 *   against known RAT patterns.
 *
 * @param config Module-specific configuration. If `null`, defaults
 *   are used.
 */
class RATShieldModule(
    private var config: RATShieldConfig = RATShieldConfig()
) : PMSSModule, SignatureUpdateHandler {

    override val moduleType: PMSSModuleType = PMSSModuleType.RATSHIELD

    private val running = AtomicBoolean(false)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var periodicScanJob: Job? = null
    private var c2MonitorJob: Job? = null

    private lateinit var appContext: Context
    private lateinit var sdkConfig: PMSSConfig
    private lateinit var signatureDatabase: RATSignatureDatabase

    // Sub-detectors (initialised lazily in initialize())
    private lateinit var knownRATDetector: KnownRATDetector
    private lateinit var accessibilityRATGuard: AccessibilityRATGuard
    private lateinit var c2TrafficMonitor: C2TrafficMonitor
    private lateinit var processInjectionMonitor: ProcessInjectionMonitor
    private lateinit var remoteDesktopDetector: RemoteDesktopDetector
    private lateinit var deviceAdminDetector: DeviceAdminDetector
    private lateinit var suspiciousPermissionDetector: SuspiciousPermissionDetector
    private lateinit var notificationListenerDetector: NotificationListenerDetector

    // Core services -- resolved after PMSS is initialised
    private var policyEngine: PolicyEngine? = null
    private var eventReporter: EventReporter? = null

    override fun initialize(context: Context, config: PMSSConfig) {
        appContext = context.applicationContext
        sdkConfig = config

        // Resolve core services
        try {
            policyEngine = lk.paymedia.pmss.core.PMSS.getPolicyEngine()
            eventReporter = lk.paymedia.pmss.core.PMSS.getEventReporter()
        } catch (e: IllegalStateException) {
            PMSSLogger.w(TAG, "PMSS core not initialized, events will not be reported")
        }

        // Load signature database
        signatureDatabase = RATSignatureDatabase()
        signatureDatabase.loadFromAssets(appContext)

        // Initialize sub-detectors
        knownRATDetector = KnownRATDetector(signatureDatabase)
        accessibilityRATGuard = AccessibilityRATGuard(signatureDatabase)
        c2TrafficMonitor = C2TrafficMonitor()
        processInjectionMonitor = ProcessInjectionMonitor()
        remoteDesktopDetector = RemoteDesktopDetector(this.config.trustedRemoteDesktopPackages)
        deviceAdminDetector = DeviceAdminDetector(this.config.hostAppPackageName)
        suspiciousPermissionDetector = SuspiciousPermissionDetector()
        notificationListenerDetector = NotificationListenerDetector(signatureDatabase)

        // Register for OTA signature updates via ConfigManager
        try {
            lk.paymedia.pmss.core.PMSS.getConfigManager().signatureUpdateHandler = this
            PMSSLogger.d(TAG, "Registered for OTA signature updates")
        } catch (e: IllegalStateException) {
            PMSSLogger.w(TAG, "Could not register for OTA signature updates", e)
        }

        PMSSLogger.i(
            TAG,
            "RATShield initialized: " +
                "sigDbVersion=${signatureDatabase.version}, " +
                "signatures=${signatureDatabase.size}"
        )
    }

    override fun start() {
        if (!running.compareAndSet(false, true)) {
            PMSSLogger.w(TAG, "RATShield already running")
            return
        }

        PMSSLogger.i(TAG, "Starting RATShield module")

        // Run initial comprehensive scan
        scope.launch {
            runComprehensiveScan()
        }

        // Start periodic comprehensive scan
        periodicScanJob = scope.launch {
            while (isActive) {
                delay(config.periodicScanIntervalMs)
                runComprehensiveScan()
            }
        }

        // Start C2 traffic monitoring if enabled
        if (config.enableC2Monitoring) {
            c2MonitorJob = scope.launch {
                while (isActive) {
                    delay(config.c2ScanIntervalMs)
                    runC2Scan()
                }
            }
        }
    }

    override fun stop() {
        if (!running.compareAndSet(true, false)) return

        periodicScanJob?.cancel()
        c2MonitorJob?.cancel()
        scope.coroutineContext.cancelChildren()

        PMSSLogger.i(TAG, "RATShield stopped")
    }

    override fun isRunning(): Boolean = running.get()

    override fun onResume(activity: Activity) {
        if (!running.get()) return

        // When the protected activity resumes, run a focused scan
        // for remote desktop and accessibility threats
        scope.launch {
            if (config.enableRemoteDesktopDetection) {
                val result = remoteDesktopDetector.scan(appContext)
                handleRemoteDesktopResult(result)
            }
            if (config.enableAccessibilityGuard) {
                val result = accessibilityRATGuard.scan(appContext)
                handleAccessibilityResult(result)
            }
        }
    }

    override fun onPause(activity: Activity) {
        // No specific action needed on pause for RATShield
    }

    override fun onDestroy(activity: Activity) {
        // No activity-scoped resources to release
    }

    /**
     * Runs a comprehensive scan using all enabled sub-detectors.
     *
     * This is the main scan entry point, invoked on start and
     * periodically thereafter.
     */
    internal suspend fun runComprehensiveScan() {
        PMSSLogger.d(TAG, "Running comprehensive RATShield scan")

        if (config.enableKnownRATDetection) {
            val result = knownRATDetector.scan(appContext)
            handleKnownRATResult(result)
        }

        if (config.enableAccessibilityGuard) {
            val result = accessibilityRATGuard.scan(appContext)
            handleAccessibilityResult(result)
        }

        if (config.enableC2Monitoring) {
            runC2Scan()
        }

        if (config.enableProcessInjectionMonitor) {
            val result = processInjectionMonitor.scan(appContext)
            handleProcessInjectionResult(result)
        }

        if (config.enableRemoteDesktopDetection) {
            val result = remoteDesktopDetector.scan(appContext)
            handleRemoteDesktopResult(result)
        }

        if (config.enableDeviceAdminDetection) {
            val result = deviceAdminDetector.scan(appContext)
            handleDeviceAdminResult(result)
        }

        if (config.enablePermissionScanning) {
            val result = suspiciousPermissionDetector.scan(appContext)
            handleSuspiciousPermissionResult(result)
        }

        if (config.enableNotificationListenerDetection) {
            val result = notificationListenerDetector.scan(appContext)
            handleNotificationListenerResult(result)
        }

        PMSSLogger.d(TAG, "Comprehensive scan completed")
    }

    /**
     * Runs a C2 traffic scan independently of the full comprehensive scan.
     */
    private fun runC2Scan() {
        val result = c2TrafficMonitor.scan()
        handleC2Result(result)
    }

    // ── Result Handlers ──────────────────────────────────────────────────

    private fun handleKnownRATResult(result: KnownRATDetectionResult) {
        if (!result.detected) return

        for (match in result.matches) {
            val decision = evaluatePolicy(ThreatClass.KNOWN_RAT_INSTALLED)
            reportThreat(
                threatClass = ThreatClass.KNOWN_RAT_INSTALLED,
                severity = Severity.CRITICAL,
                action = decision.action,
                offenderPkg = match.packageName,
                riskScore = 10, // Low trust score = high risk
                shouldReport = decision.shouldReport
            )
        }
    }

    private fun handleAccessibilityResult(result: AccessibilityRATResult) {
        if (!result.detected) return

        for (service in result.suspiciousServices) {
            val decision = evaluatePolicy(ThreatClass.ACCESSIBILITY_RAT)
            reportThreat(
                threatClass = ThreatClass.ACCESSIBILITY_RAT,
                severity = if (service.isKnownRAT) Severity.CRITICAL else Severity.HIGH,
                action = decision.action,
                offenderPkg = service.packageName,
                riskScore = if (service.isKnownRAT) 5 else 25,
                shouldReport = decision.shouldReport
            )
        }
    }

    private fun handleC2Result(result: C2DetectionResult) {
        if (!result.detected) return

        val decision = evaluatePolicy(ThreatClass.C2_TRAFFIC)
        // Report once for the overall C2 detection (avoid flooding)
        reportThreat(
            threatClass = ThreatClass.C2_TRAFFIC,
            severity = Severity.HIGH,
            action = decision.action,
            offenderPkg = null,
            riskScore = 20,
            shouldReport = decision.shouldReport
        )
    }

    private fun handleProcessInjectionResult(result: ProcessInjectionResult) {
        if (!result.detected) return

        val decision = evaluatePolicy(ThreatClass.PROCESS_INJECTION)
        val offenderLib = result.injectedLibraries.firstOrNull()?.path
        reportThreat(
            threatClass = ThreatClass.PROCESS_INJECTION,
            severity = Severity.CRITICAL,
            action = decision.action,
            offenderPkg = offenderLib,
            riskScore = 5,
            shouldReport = decision.shouldReport
        )
    }

    private fun handleRemoteDesktopResult(result: RemoteDesktopDetectionResult) {
        if (!result.detected) return

        for (app in result.activeApps.filter { !it.isTrusted }) {
            val decision = evaluatePolicy(ThreatClass.REMOTE_DESKTOP_ACTIVE)
            reportThreat(
                threatClass = ThreatClass.REMOTE_DESKTOP_ACTIVE,
                severity = if (app.isScreenSharing) Severity.CRITICAL else Severity.HIGH,
                action = decision.action,
                offenderPkg = app.packageName,
                riskScore = if (app.isScreenSharing) 10 else 30,
                shouldReport = decision.shouldReport
            )
        }
    }

    private fun handleDeviceAdminResult(result: DeviceAdminDetectionResult) {
        if (!result.detected) return

        for (admin in result.suspiciousAdmins) {
            val decision = evaluatePolicy(ThreatClass.DEVICE_ADMIN_ABUSE)
            reportThreat(
                threatClass = ThreatClass.DEVICE_ADMIN_ABUSE,
                severity = if (admin.preventsUninstall) Severity.HIGH else Severity.MEDIUM,
                action = decision.action,
                offenderPkg = admin.packageName,
                riskScore = if (admin.preventsUninstall) 20 else 40,
                shouldReport = decision.shouldReport
            )
        }
    }

    private fun handleSuspiciousPermissionResult(result: SuspiciousPermissionResult) {
        if (!result.detected) return

        for (pkg in result.flaggedPackages) {
            val decision = evaluatePolicy(ThreatClass.SUSPICIOUS_PERMISSIONS)
            reportThreat(
                threatClass = ThreatClass.SUSPICIOUS_PERMISSIONS,
                severity = if (pkg.riskScore >= 80) Severity.HIGH else Severity.MEDIUM,
                action = decision.action,
                offenderPkg = pkg.packageName,
                riskScore = 100 - pkg.riskScore, // Invert: high risk score = low trust
                shouldReport = decision.shouldReport
            )
        }
    }

    private fun handleNotificationListenerResult(result: NotificationListenerResult) {
        if (!result.detected) return

        for (listener in result.suspiciousListeners) {
            val decision = evaluatePolicy(ThreatClass.NOTIFICATION_LISTENER_ABUSE)
            reportThreat(
                threatClass = ThreatClass.NOTIFICATION_LISTENER_ABUSE,
                severity = if (listener.isKnownRAT) Severity.CRITICAL else Severity.MEDIUM,
                action = decision.action,
                offenderPkg = listener.packageName,
                riskScore = if (listener.isKnownRAT) 10 else 40,
                shouldReport = decision.shouldReport
            )
        }
    }

    // ── Policy & Reporting ───────────────────────────────────────────────

    /**
     * Evaluates the current policy for a given threat class.
     *
     * @param threatClass The threat class to evaluate.
     * @return The [lk.paymedia.pmss.core.policy.PolicyDecision] describing
     *         the action to enforce and whether the event should be reported.
     *         Falls back to `(REPORT, shouldReport=true)` when the policy
     *         engine is unavailable.
     */
    private fun evaluatePolicy(threatClass: ThreatClass): lk.paymedia.pmss.core.policy.PolicyDecision {
        return policyEngine?.evaluate(moduleType, threatClass)
            ?: lk.paymedia.pmss.core.policy.PolicyDecision(PMSSAction.REPORT, shouldReport = true)
    }

    /**
     * Reports a threat event to the event reporter.
     *
     * When [shouldReport] is `false` (cooldown window), enforcement still
     * runs via the EventReporter pipeline but the event is NOT transmitted
     * to the backend.
     */
    private fun reportThreat(
        threatClass: ThreatClass,
        severity: Severity,
        action: PMSSAction,
        offenderPkg: String?,
        riskScore: Int,
        shouldReport: Boolean = true
    ) {
        val reporter = eventReporter ?: run {
            PMSSLogger.w(TAG, "EventReporter not available, cannot report threat")
            return
        }

        try {
            val deviceHash = DeviceFingerprint.generate(appContext)
            val sessionHash = try {
                lk.paymedia.pmss.core.PMSS.getSessionHash()
            } catch (e: IllegalStateException) {
                ""
            }

            val event = ThreatEvent(
                timestamp = generateTimestamp(),
                appId = sdkConfig.appId,
                deviceHash = deviceHash,
                sessionHash = sessionHash,
                module = moduleType,
                threatClass = threatClass,
                severity = severity,
                actionTaken = action,
                osVersion = Build.VERSION.RELEASE,
                sdkVersion = BuildConfig.PMSS_SDK_VERSION,
                offenderPkg = offenderPkg,
                riskScore = riskScore
            )

            reporter.report(event, shouldReport = shouldReport)
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to report threat event", e)
        }
    }

    /**
     * Returns the signature database for external access
     * (e.g. for signature DB update delivery).
     */
    fun getSignatureDatabase(): RATSignatureDatabase = signatureDatabase

    /**
     * Generates an ISO-8601 UTC timestamp string for event reporting.
     *
     * Uses [SimpleDateFormat] instead of `java.time` to support minSdk 24.
     *
     * @return An ISO-8601 formatted timestamp string (e.g. "2025-06-15T08:30:00.000Z").
     */
    private fun generateTimestamp(): String {
        val sdf = SimpleDateFormat(ISO_8601_FORMAT, Locale.US)
        sdf.timeZone = TimeZone.getTimeZone("UTC")
        return sdf.format(Date())
    }

    // ── SignatureUpdateHandler ────────────────────────────────────

    /**
     * Receives a verified OTA signature payload from [ConfigManager]
     * and applies it to the local [RATSignatureDatabase].
     *
     * @param json The raw JSON body, already HMAC-verified by ConfigManager.
     * @return `true` if the update was applied, `false` otherwise.
     */
    override fun onSignaturePayload(json: String): Boolean {
        if (!::signatureDatabase.isInitialized) {
            PMSSLogger.w(TAG, "Signature database not initialised, ignoring OTA update")
            return false
        }

        return try {
            val payload = signatureDatabase.deserialisePayload(json)
            if (payload == null) {
                PMSSLogger.e(TAG, "Failed to parse OTA signature payload")
                return false
            }

            val applied = signatureDatabase.applyUpdate(payload)
            if (applied) {
                PMSSLogger.i(
                    TAG,
                    "OTA signature update applied: v${payload.version}, " +
                        "${payload.signatures.size} signatures"
                )
            }
            applied
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Error applying OTA signature update", e)
            false
        }
    }

    companion object {
        private const val TAG = "RATShield"

        /** ISO-8601 date format pattern for UTC timestamps. */
        private const val ISO_8601_FORMAT = "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'"
    }
}
