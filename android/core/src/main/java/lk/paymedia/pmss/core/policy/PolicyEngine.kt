/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.policy

import lk.paymedia.pmss.core.PMSSModuleType
import lk.paymedia.pmss.core.models.PMSSAction
import lk.paymedia.pmss.core.models.ThreatClass
import lk.paymedia.pmss.core.util.InternalCallerCheck
import lk.paymedia.pmss.core.util.PMSSLogger
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

/**
 * Thread-safe policy engine that evaluates threat events against
 * the active policy configuration.
 *
 * The engine determines the appropriate [PMSSAction] for a given
 * module and threat class by consulting the remotely configured
 * policy rules. If no specific rule exists, a built-in default
 * action is returned.
 *
 * ## Configuration Updates
 *
 * The active policy can be updated at any time via [updatePolicy].
 * Updates are atomic and immediately visible to all evaluating
 * threads. The engine uses [AtomicReference] to ensure lock-free
 * reads during evaluation.
 *
 * ## Risk Score Management
 *
 * The engine maintains a running session risk score that is
 * adjusted based on threat detections. The score starts at 100
 * (fully trusted) and decreases as threats are detected.
 *
 * ## Cooldown Semantics (F9 security fix)
 *
 * Cooldown windows suppress **event reporting only**, never the
 * enforcement action returned to the caller. When a threat is in
 * cooldown, [evaluate] returns the previously-enforced action with
 * [PolicyDecision.shouldReport] set to `false`. Callers MUST honour
 * the action (to keep enforcement consistent across repeated
 * detections) and skip network/telemetry submission when
 * `shouldReport` is `false`.
 *
 * Previously [evaluate] returned [PMSSAction.ALLOW] during cooldown,
 * which allowed an attacker to bypass BLOCK/KILL enforcement for the
 * entire cooldown window after a single spurious detection.
 *
 * ## Breaking Change
 *
 * The return type of [evaluate] changed from [PMSSAction] to
 * [PolicyDecision]. All call sites must be updated to read
 * `decision.action` for enforcement and `decision.shouldReport`
 * to decide whether to emit a [lk.paymedia.pmss.core.models.ThreatEvent].
 *
 * @see PolicyConfig for the policy schema.
 * @see [evaluate] for the primary evaluation method.
 * @see PolicyDecision for the evaluation result type.
 */
class PolicyEngine {

    private val policyRef = AtomicReference(PolicyConfig.default())

    /**
     * Current session risk score (0-100). Starts at 100 (trusted)
     * and decreases as threats are detected.
     */
    @Volatile
    var sessionRiskScore: Int = INITIAL_RISK_SCORE
        private set

    /**
     * Cooldown tracker: key = "module:threatClass", value = last event timestamp.
     * Prevents duplicate events from flooding the system.
     */
    private val cooldownTracker = ConcurrentHashMap<String, Long>()

    /**
     * Per-(module, threatClass) cache of the most recent non-cooldown
     * enforcement action. Used to keep enforcement consistent across
     * repeated detections while cooldown suppresses *reporting* only.
     *
     * Key format: `"$moduleKey:$threatKey"`.
     */
    private val lastActionCache = ConcurrentHashMap<String, PMSSAction>()

    /**
     * Returns the currently active policy configuration.
     */
    val currentPolicy: PolicyConfig
        get() = policyRef.get()

    /**
     * Atomically updates the active policy configuration.
     *
     * The new policy takes effect immediately for all subsequent
     * evaluations. In-flight evaluations that started before the
     * update may use either the old or new policy (both are valid).
     *
     * ## Visibility (F12 security fix)
     *
     * This API is `internal` and guarded by [InternalCallerCheck] so
     * that in-process attackers (Frida, reflection, integrator code)
     * cannot overwrite the active policy with a permissive one. The
     * stack-trace based check is a **weak defence** — real hardening
     * lives in the F7 native cross-check.
     *
     * @param policy The new [PolicyConfig] to apply.
     */
    internal fun updatePolicy(policy: PolicyConfig) {
        InternalCallerCheck.assertInternalCaller()
        policyRef.set(policy)
        PMSSLogger.i(TAG, "Policy updated to version ${policy.version}")
    }

    /**
     * Evaluates a threat detection and returns a [PolicyDecision]
     * describing the action to enforce and whether to report.
     *
     * The evaluation process:
     * 1. Checks if the module is enabled in the current policy. A
     *    disabled module returns `(ALLOW, shouldReport=false)`.
     * 2. Looks up the threat rule for the specific threat class.
     * 3. If the rule is in cooldown, returns the cached last-enforced
     *    action with `shouldReport=false` — enforcement stays
     *    consistent, but no event is emitted.
     * 4. Otherwise, adjusts the session risk score, caches the
     *    resolved action, and returns `(action, shouldReport=true)`.
     * 5. If no rule is configured, falls back to the built-in default.
     *
     * @param module The module that detected the threat.
     * @param threatClass The specific threat classification.
     * @return A [PolicyDecision] with the enforcement action and a
     *         flag indicating whether the caller should report the
     *         event to the backend.
     */
    fun evaluate(module: PMSSModuleType, threatClass: ThreatClass): PolicyDecision {
        val policy = policyRef.get()
        val moduleKey = module.name.lowercase()
        val threatKey = threatClass.name.lowercase()
        val cacheKey = "$moduleKey:$threatKey"

        // Check if module is enabled
        val modulePolicy = policy.modules[moduleKey]
        if (modulePolicy != null && !modulePolicy.enabled) {
            PMSSLogger.d(TAG, "Module $moduleKey is disabled by policy")
            return PolicyDecision(PMSSAction.ALLOW, shouldReport = false)
        }

        // Look up threat rule
        val threatRule = modulePolicy?.threatRules?.get(threatKey)

        if (threatRule != null) {
            // Cooldown branch: suppress reporting ONLY; enforcement must
            // still apply the last-known action to avoid a bypass window.
            if (threatRule.cooldownMs > 0 && isInCooldown(moduleKey, threatKey, threatRule.cooldownMs)) {
                val enforcedAction = lastActionCache[cacheKey] ?: threatRule.action
                PMSSLogger.d(
                    TAG,
                    "Threat $threatKey in cooldown — enforcing $enforcedAction, suppressing report"
                )
                return PolicyDecision(enforcedAction, shouldReport = false)
            }

            // Update cooldown tracker
            recordEvent(moduleKey, threatKey)

            // Apply kill switch if active (downgrade BLOCK/KILL/WARN → REPORT).
            // Kill-switch path short-circuits risk scoring, matching prior behaviour.
            val killSwitch = lk.paymedia.pmss.core.killswitch.KillSwitchVerifier.getInstance()
            if (killSwitch.isActive) {
                val downgraded = killSwitch.applyKillSwitch(threatRule.action)
                if (downgraded != threatRule.action) {
                    PMSSLogger.d(TAG, "Kill switch active: $threatKey action downgraded " +
                        "${threatRule.action} → $downgraded")
                }
                lastActionCache[cacheKey] = downgraded
                return PolicyDecision(downgraded, shouldReport = true)
            }

            // Adjust risk score
            adjustRiskScore(-threatRule.riskScoreImpact)
            lastActionCache[cacheKey] = threatRule.action

            PMSSLogger.i(TAG, "Policy evaluated: $moduleKey:$threatKey -> ${threatRule.action}")
            return PolicyDecision(threatRule.action, shouldReport = true)
        }

        // No specific rule found; use built-in defaults
        val defaultAction = getDefaultAction(threatClass)
        adjustRiskScore(-getDefaultRiskImpact(threatClass))
        recordEvent(moduleKey, threatKey)
        lastActionCache[cacheKey] = defaultAction

        PMSSLogger.i(TAG, "Policy default: $moduleKey:$threatKey -> $defaultAction")
        return PolicyDecision(defaultAction, shouldReport = true)
    }

    /**
     * Checks whether a module is enabled in the current policy.
     *
     * @param module The module type to check.
     * @return `true` if the module is enabled or has no explicit policy (defaults to enabled).
     */
    fun isModuleEnabled(module: PMSSModuleType): Boolean {
        val policy = policyRef.get()
        val modulePolicy = policy.modules[module.name.lowercase()]
        return modulePolicy?.enabled ?: true
    }

    /**
     * Resets the session risk score to the initial value (100).
     * Typically called when a new session starts.
     *
     * ## Visibility (F12 security fix)
     *
     * This API is `internal` and guarded by [InternalCallerCheck] so
     * that in-process attackers (Frida, reflection, integrator code)
     * cannot zero out accumulated session risk to bypass enforcement.
     * The stack-trace based check is a **weak defence** — real
     * hardening lives in the F7 native cross-check.
     */
    internal fun resetRiskScore() {
        InternalCallerCheck.assertInternalCaller()
        sessionRiskScore = INITIAL_RISK_SCORE
        cooldownTracker.clear()
        lastActionCache.clear()
        PMSSLogger.d(TAG, "Risk score reset to $INITIAL_RISK_SCORE")
    }

    /**
     * Returns the risk score impact for a given threat class from
     * the current policy, or the built-in default.
     *
     * @param module The module type.
     * @param threatClass The threat class.
     * @return The risk score impact (positive integer to deduct).
     */
    fun getRiskImpact(module: PMSSModuleType, threatClass: ThreatClass): Int {
        val policy = policyRef.get()
        val moduleKey = module.name.lowercase()
        val threatKey = threatClass.name.lowercase()

        val rule = policy.modules[moduleKey]?.threatRules?.get(threatKey)
        return rule?.riskScoreImpact ?: getDefaultRiskImpact(threatClass)
    }

    /**
     * Adjusts the session risk score, clamping to [0, 100].
     */
    private fun adjustRiskScore(delta: Int) {
        sessionRiskScore = (sessionRiskScore + delta).coerceIn(0, 100)
        PMSSLogger.d(TAG, "Risk score adjusted by $delta, now $sessionRiskScore")
    }

    /**
     * Checks if a threat event is within its cooldown period.
     */
    private fun isInCooldown(moduleKey: String, threatKey: String, cooldownMs: Long): Boolean {
        val key = "$moduleKey:$threatKey"
        val lastEventTime = cooldownTracker[key] ?: return false
        return (System.currentTimeMillis() - lastEventTime) < cooldownMs
    }

    /**
     * Records a threat event timestamp for cooldown tracking.
     */
    private fun recordEvent(moduleKey: String, threatKey: String) {
        cooldownTracker["$moduleKey:$threatKey"] = System.currentTimeMillis()
    }

    /**
     * Test-only: clears the cooldown tracker so the next [evaluate]
     * call for a given (module, threatClass) bypasses the cooldown
     * branch. Not intended for production use.
     */
    internal fun clearCooldownsForTest() {
        cooldownTracker.clear()
    }

    /**
     * Returns the default action for a threat class when no policy rule exists.
     *
     * Critical threats default to BLOCK or KILL. Lower-severity threats
     * default to REPORT or WARN.
     */
    private fun getDefaultAction(threatClass: ThreatClass): PMSSAction {
        return when (threatClass) {
            // Critical: kill the app
            ThreatClass.FRIDA_DETECTED,
            ThreatClass.XPOSED_DETECTED,
            ThreatClass.BINARY_TAMPERED -> PMSSAction.KILL

            // Critical RAT vectors: terminate immediately
            ThreatClass.ACCESSIBILITY_RAT -> PMSSAction.KILL

            // High: block the operation
            // Tightened for RAT defense (Gigabud, SpyNote, Cerberus, etc.):
            // accessibility abuse, known RAT, remote desktop, notification listener,
            // and C2 traffic are all on-device fraud vectors and must be blocked.
            ThreatClass.DEBUGGER_ATTACHED,
            ThreatClass.APP_SIGNATURE_MISMATCH,
            ThreatClass.PROCESS_INJECTION,
            ThreatClass.ROOT_DETECTED,
            ThreatClass.DEVELOPER_OPTIONS,
            ThreatClass.VIRTUAL_SPACE_DETECTED,
            ThreatClass.BIOMETRIC_SPOOF,
            ThreatClass.REPLAY_ATTACK,
            ThreatClass.CREDENTIAL_COMPROMISED,
            ThreatClass.ACCESSIBILITY_ABUSE,
            ThreatClass.KNOWN_RAT_INSTALLED,
            ThreatClass.REMOTE_DESKTOP_ACTIVE,
            ThreatClass.NOTIFICATION_LISTENER_ABUSE,
            ThreatClass.C2_TRAFFIC,
            ThreatClass.DEVICE_ADMIN_ABUSE -> PMSSAction.BLOCK

            // Medium: warn the user
            ThreatClass.OVERLAY_DETECTED,
            ThreatClass.TAPJACKING,
            ThreatClass.EMULATOR_DETECTED,
            ThreatClass.SCREEN_RECORDING,
            ThreatClass.CERT_PIN_FAILURE,
            ThreatClass.TLS_DOWNGRADE -> PMSSAction.WARN

            // Low: report only
            ThreatClass.CUSTOM_KEYBOARD,
            ThreatClass.SUSPICIOUS_PERMISSIONS,
            ThreatClass.JAILBREAK_DETECTED,
            ThreatClass.OS_OUTDATED,
            ThreatClass.SIDELOADED_APP,
            ThreatClass.NO_SCREEN_LOCK,
            ThreatClass.NO_HSM,
            ThreatClass.INSECURE_NETWORK,
            ThreatClass.PLAY_INTEGRITY_FAIL,
            ThreatClass.APP_ATTEST_FAIL,
            ThreatClass.CLEARTEXT_TRAFFIC,
            ThreatClass.AUTH_FAILURE,
            ThreatClass.BEHAVIOURAL_ANOMALY,
            ThreatClass.CONFIG_TAMPERING -> PMSSAction.REPORT
        }
    }

    /**
     * Returns the default risk score impact for a threat class
     * when no policy rule specifies an override.
     */
    private fun getDefaultRiskImpact(threatClass: ThreatClass): Int {
        return when (threatClass) {
            ThreatClass.FRIDA_DETECTED,
            ThreatClass.XPOSED_DETECTED,
            ThreatClass.BINARY_TAMPERED -> 50

            ThreatClass.DEBUGGER_ATTACHED,
            ThreatClass.APP_SIGNATURE_MISMATCH,
            ThreatClass.PROCESS_INJECTION,
            ThreatClass.ROOT_DETECTED,
            ThreatClass.DEVELOPER_OPTIONS,
            ThreatClass.VIRTUAL_SPACE_DETECTED,
            ThreatClass.BIOMETRIC_SPOOF,
            ThreatClass.REPLAY_ATTACK,
            ThreatClass.CREDENTIAL_COMPROMISED,
            ThreatClass.ACCESSIBILITY_ABUSE,
            ThreatClass.ACCESSIBILITY_RAT,
            ThreatClass.KNOWN_RAT_INSTALLED,
            ThreatClass.REMOTE_DESKTOP_ACTIVE,
            ThreatClass.NOTIFICATION_LISTENER_ABUSE,
            ThreatClass.C2_TRAFFIC,
            ThreatClass.DEVICE_ADMIN_ABUSE -> 30

            ThreatClass.OVERLAY_DETECTED,
            ThreatClass.TAPJACKING,
            ThreatClass.EMULATOR_DETECTED,
            ThreatClass.CERT_PIN_FAILURE,
            ThreatClass.TLS_DOWNGRADE -> 20

            ThreatClass.SCREEN_RECORDING,
            ThreatClass.CUSTOM_KEYBOARD,
            ThreatClass.SUSPICIOUS_PERMISSIONS,
            ThreatClass.JAILBREAK_DETECTED,
            ThreatClass.OS_OUTDATED,
            ThreatClass.SIDELOADED_APP,
            ThreatClass.NO_SCREEN_LOCK,
            ThreatClass.NO_HSM,
            ThreatClass.INSECURE_NETWORK,
            ThreatClass.PLAY_INTEGRITY_FAIL,
            ThreatClass.APP_ATTEST_FAIL,
            ThreatClass.CLEARTEXT_TRAFFIC,
            ThreatClass.AUTH_FAILURE,
            ThreatClass.BEHAVIOURAL_ANOMALY,
            ThreatClass.CONFIG_TAMPERING -> 10
        }
    }

    companion object {
        private const val TAG = "PolicyEngine"

        /** Initial risk score for a new session. */
        const val INITIAL_RISK_SCORE = 100
    }
}

/**
 * Result of a [PolicyEngine.evaluate] call.
 *
 * @property action The [PMSSAction] the caller MUST enforce (even
 *                  when [shouldReport] is `false`).
 * @property shouldReport `true` if the caller should construct and
 *                  submit a [lk.paymedia.pmss.core.models.ThreatEvent]
 *                  to the telemetry pipeline. `false` when the
 *                  detection is within a cooldown window — local
 *                  enforcement still applies, but the event is
 *                  suppressed to prevent flooding the backend.
 */
data class PolicyDecision(
    val action: PMSSAction,
    val shouldReport: Boolean
)
