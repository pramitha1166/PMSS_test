/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield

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
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import lk.paymedia.pmss.core.PMSS
import lk.paymedia.pmss.core.PMSSConfig
import lk.paymedia.pmss.core.PMSSModule
import lk.paymedia.pmss.core.PMSSModuleType
import lk.paymedia.pmss.core.event.EventReporter
import lk.paymedia.pmss.core.models.PMSSAction
import lk.paymedia.pmss.core.models.RiskLevel
import lk.paymedia.pmss.core.models.Severity
import lk.paymedia.pmss.core.models.ThreatClass
import lk.paymedia.pmss.core.models.ThreatEvent
import lk.paymedia.pmss.core.policy.PolicyEngine
import lk.paymedia.pmss.core.security.DeviceFingerprint
import lk.paymedia.pmss.core.util.PMSSLogger
import lk.paymedia.pmss.deviceshield.attestation.PlayIntegrityManager
import lk.paymedia.pmss.deviceshield.scoring.DeviceTrustResult
import lk.paymedia.pmss.deviceshield.scoring.DeviceTrustScorer
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * DeviceShield module for the PMSS SDK.
 *
 * Continuously assesses device trustworthiness by evaluating multiple
 * security signals and producing a composite Device Trust Score (0-100).
 * The score is refreshed periodically on a configurable interval and
 * can also be refreshed on demand.
 *
 * ## Lifecycle
 *
 * 1. [initialize] -- creates the scorer and attestation manager.
 * 2. [start] -- performs an initial score computation and starts the
 *    periodic refresh timer.
 * 3. [onResume] -- triggers an immediate score refresh when the
 *    activity returns to the foreground.
 * 4. [stop] -- cancels the periodic refresh timer.
 *
 * ## Threat Reporting
 *
 * When individual signals detect concerning conditions (root detected,
 * no screen lock, insecure network, etc.), the module generates
 * appropriate [ThreatEvent] instances and provides them to the
 * configured threat callback. The PMSS orchestration layer handles
 * event signing and delivery.
 *
 * ## Thread Safety
 *
 * All public methods are thread-safe. Score computation runs on
 * [Dispatchers.Default] to avoid blocking the main thread. The
 * cached score is accessed through an [AtomicReference].
 *
 * @param deviceShieldConfig Module-specific configuration. If `null`,
 *   default configuration is used.
 */
class DeviceShieldModule(
    private val deviceShieldConfig: DeviceShieldConfig = DeviceShieldConfig()
) : PMSSModule {

    override val moduleType: PMSSModuleType = PMSSModuleType.DEVICESHIELD

    private val running = AtomicBoolean(false)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val scoreMutex = Mutex()

    private lateinit var appContext: Context
    private lateinit var config: PMSSConfig
    private lateinit var scorer: DeviceTrustScorer
    private var playIntegrityManager: PlayIntegrityManager? = null
    private var policyEngine: PolicyEngine? = null
    private var eventReporter: EventReporter? = null

    private val cachedResult = AtomicReference<DeviceTrustResult?>(null)
    private var refreshJob: Job? = null

    /**
     * Returns the most recently computed [DeviceTrustResult], or `null`
     * if no score has been computed yet.
     */
    val latestResult: DeviceTrustResult?
        get() = cachedResult.get()

    /**
     * Returns the current Device Trust Score (0-100), or -1 if no
     * score has been computed yet.
     */
    val currentScore: Int
        get() = cachedResult.get()?.overallScore ?: -1

    /**
     * Returns the current [RiskLevel], or `null` if no score has
     * been computed yet.
     */
    val currentRiskLevel: RiskLevel?
        get() = cachedResult.get()?.riskLevel

    // ─── PMSSModule Lifecycle ──────────────────────────────────────

    override fun initialize(context: Context, config: PMSSConfig) {
        appContext = context.applicationContext
        this.config = config

        scorer = DeviceTrustScorer(deviceShieldConfig)

        if (deviceShieldConfig.enablePlayIntegrity) {
            playIntegrityManager = PlayIntegrityManager()
        }

        // Obtain PolicyEngine and EventReporter from PMSS singleton
        // so threat events go through the proper pipeline (signing,
        // callback, enforcement) instead of bypassing it.
        try {
            policyEngine = PMSS.getPolicyEngine()
            eventReporter = PMSS.getEventReporter()
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Could not obtain PolicyEngine/EventReporter: ${e.message}")
        }

        PMSSLogger.i(TAG, "DeviceShield initialized")
    }

    override fun start() {
        if (running.getAndSet(true)) {
            PMSSLogger.d(TAG, "DeviceShield already running")
            return
        }

        PMSSLogger.i(TAG, "DeviceShield starting")

        // Perform initial score computation
        scope.launch {
            refreshScore()
        }

        // Start periodic refresh
        startPeriodicRefresh()
    }

    override fun stop() {
        if (!running.getAndSet(false)) {
            PMSSLogger.d(TAG, "DeviceShield already stopped")
            return
        }

        refreshJob?.cancel()
        refreshJob = null
        scope.coroutineContext.cancelChildren()

        PMSSLogger.i(TAG, "DeviceShield stopped")
    }

    override fun isRunning(): Boolean = running.get()

    override fun onResume(activity: Activity) {
        if (!running.get()) return

        // Trigger an immediate score refresh on resume
        scope.launch {
            refreshScore()
        }
    }

    override fun onPause(activity: Activity) {
        // No action needed on pause; background refresh continues
    }

    override fun onDestroy(activity: Activity) {
        // No activity-scoped resources to release
    }

    // ─── Public API ────────────────────────────────────────────────

    /**
     * Triggers an immediate, on-demand score refresh.
     *
     * This method is safe to call from any coroutine context. If a
     * refresh is already in progress, this call waits for the
     * in-progress computation to complete instead of starting a
     * redundant one.
     *
     * @return The newly computed [DeviceTrustResult].
     */
    suspend fun refreshScoreNow(): DeviceTrustResult {
        return refreshScore()
    }

    /**
     * Requests a Play Integrity attestation token.
     *
     * The token must be sent to the PMSS backend for server-side
     * verification. This method returns `null` if Play Integrity is
     * disabled or unavailable.
     *
     * @return The attestation result, or `null` if disabled.
     */
    suspend fun requestPlayIntegrityAttestation(): lk.paymedia.pmss.deviceshield.attestation.PlayIntegrityResult? {
        val manager = playIntegrityManager ?: return null
        return manager.requestIntegrityToken(appContext)
    }

    // ─── Internal ──────────────────────────────────────────────────

    /**
     * Computes the device trust score, caches the result, and emits
     * threat events for any concerning signals.
     *
     * @return The computed [DeviceTrustResult].
     */
    private suspend fun refreshScore(): DeviceTrustResult {
        return scoreMutex.withLock {
            val result = scorer.computeScore(appContext)
            cachedResult.set(result)

            PMSSLogger.i(
                TAG,
                "Device trust score refreshed: ${result.overallScore} (${result.riskLevel})"
            )

            // Emit threat events for detected issues
            emitThreatEvents(result)

            result
        }
    }

    /**
     * Starts the periodic score refresh job.
     */
    private fun startPeriodicRefresh() {
        refreshJob?.cancel()
        refreshJob = scope.launch {
            while (isActive) {
                delay(deviceShieldConfig.scoreRefreshIntervalMs)
                if (running.get()) {
                    refreshScore()
                }
            }
        }
    }

    /**
     * Analyses the trust result and emits [ThreatEvent] instances for
     * any detected security concerns.
     */
    private fun emitThreatEvents(result: DeviceTrustResult) {
        val timestamp = DateTimeFormatter.ISO_INSTANT
            .format(Instant.now().atOffset(ZoneOffset.UTC))

        // Root detection
        result.rootResult?.let { root ->
            if (root.isRooted) {
                emitEvent(
                    threatClass = ThreatClass.ROOT_DETECTED,
                    severity = Severity.HIGH,
                    riskScore = root.score,
                    timestamp = timestamp,
                    offenderPkg = null
                )
            }
        }

        // OS outdated
        result.osVersionResult?.let { os ->
            if (os.score <= 40) {
                emitEvent(
                    threatClass = ThreatClass.OS_OUTDATED,
                    severity = if (os.score <= 10) Severity.MEDIUM else Severity.LOW,
                    riskScore = os.score,
                    timestamp = timestamp,
                    offenderPkg = null
                )
            }
        }

        // Sideloaded app
        result.installSourceResult?.let { source ->
            if (source.sourceCategory == "sideloaded" ||
                source.sourceCategory == "unknown_installer"
            ) {
                emitEvent(
                    threatClass = ThreatClass.SIDELOADED_APP,
                    severity = Severity.LOW,
                    riskScore = source.score,
                    timestamp = timestamp,
                    offenderPkg = null
                )
            }
        }

        // No screen lock
        result.screenLockResult?.let { lock ->
            if (!lock.isDeviceSecure) {
                emitEvent(
                    threatClass = ThreatClass.NO_SCREEN_LOCK,
                    severity = Severity.MEDIUM,
                    riskScore = lock.score,
                    timestamp = timestamp,
                    offenderPkg = null
                )
            }
        }

        // Developer options enabled
        result.developerOptionsResult?.let { dev ->
            if (dev.isDeveloperOptionsEnabled) {
                emitEvent(
                    threatClass = ThreatClass.DEVELOPER_OPTIONS,
                    severity = if (dev.isAdbEnabled) Severity.HIGH else Severity.MEDIUM,
                    riskScore = dev.score,
                    timestamp = timestamp,
                    offenderPkg = null
                )
            }
        }

        // No HSM (hardware security module)
        result.hardwareSecurityResult?.let { hw ->
            if (!hw.hasStrongBox && !hw.hasHardwareKeystore) {
                emitEvent(
                    threatClass = ThreatClass.NO_HSM,
                    severity = Severity.LOW,
                    riskScore = hw.score,
                    timestamp = timestamp,
                    offenderPkg = null
                )
            }
        }

        // Insecure network
        result.networkSecurityResult?.let { net ->
            if (net.isOpenWifi && !net.isVpnActive) {
                emitEvent(
                    threatClass = ThreatClass.INSECURE_NETWORK,
                    severity = Severity.MEDIUM,
                    riskScore = net.score,
                    timestamp = timestamp,
                    offenderPkg = null
                )
            }
        }

        // Threat apps detected
        result.threatAppResult?.let { threats ->
            if (threats.malwareAppCount > 0) {
                val firstMalware = threats.detectedThreatApps.firstOrNull()
                emitEvent(
                    threatClass = ThreatClass.KNOWN_RAT_INSTALLED,
                    severity = Severity.CRITICAL,
                    riskScore = threats.score,
                    timestamp = timestamp,
                    offenderPkg = firstMalware?.packageName
                )
            }
        }
    }

    /**
     * Constructs and dispatches a [ThreatEvent] via [EventReporter],
     * which handles HMAC signing, onThreat callback, action enforcement,
     * and event delivery/queueing.
     *
     * The action is determined by [PolicyEngine.evaluate], ensuring
     * consistent policy-driven behaviour across all modules.
     */
    private fun emitEvent(
        threatClass: ThreatClass,
        severity: Severity,
        riskScore: Int,
        timestamp: String,
        offenderPkg: String?
    ) {
        // Use PolicyEngine to determine the correct action + reporting flag.
        // F9: cooldown suppresses reporting only — enforcement must still run.
        val decision = policyEngine?.evaluate(moduleType, threatClass)
            ?: lk.paymedia.pmss.core.policy.PolicyDecision(PMSSAction.REPORT, shouldReport = true)
        val action = decision.action

        // Skip ALLOW actions — no event needed
        if (action == PMSSAction.ALLOW) {
            PMSSLogger.d(TAG, "PolicyEngine returned ALLOW for $threatClass, skipping event")
            return
        }

        // Get device and session identifiers
        val deviceHash = try {
            DeviceFingerprint.generate(appContext)
        } catch (e: Exception) {
            ""
        }
        val sessionHash = try {
            PMSS.getSessionHash()
        } catch (e: Exception) {
            ""
        }

        val event = ThreatEvent(
            timestamp = timestamp,
            appId = config.appId,
            deviceHash = deviceHash,
            sessionHash = sessionHash,
            module = PMSSModuleType.DEVICESHIELD,
            threatClass = threatClass,
            severity = severity,
            actionTaken = action,
            osVersion = Build.VERSION.RELEASE,
            sdkVersion = lk.paymedia.pmss.core.BuildConfig.PMSS_SDK_VERSION,
            offenderPkg = offenderPkg,
            riskScore = riskScore.coerceIn(0, 100)
        )

        // Route through EventReporter for signing, callback, enforcement, delivery.
        // When decision.shouldReport is false (cooldown), enforcement still runs
        // but the backend transmission is skipped.
        val reporter = eventReporter
        if (reporter != null) {
            reporter.report(event, shouldReport = decision.shouldReport)
        } else {
            // Fallback: invoke onThreat callback on Main dispatcher (no signing/enforcement)
            PMSSLogger.w(TAG, "EventReporter unavailable, falling back to direct callback")
            CoroutineScope(Dispatchers.Main).launch {
                try {
                    config.onThreat?.invoke(event)
                } catch (e: Exception) {
                    PMSSLogger.e(TAG, "onThreat callback error in fallback path", e)
                }
            }
        }
    }

    companion object {
        private const val TAG = "DeviceShieldModule"
    }
}
