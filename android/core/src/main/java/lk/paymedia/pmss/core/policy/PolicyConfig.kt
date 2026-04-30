/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.policy

import com.squareup.moshi.Json
import com.squareup.moshi.JsonClass
import lk.paymedia.pmss.core.models.PMSSAction

/**
 * Root policy configuration matching the PayMedia Config Service
 * JSON schema.
 *
 * The policy configuration defines how each module should respond
 * to specific threat classes. It can be remotely updated via the
 * config service to allow dynamic security posture adjustment
 * without app updates.
 *
 * @property version Schema version of the policy configuration.
 * @property sessionRiskThresholds Score boundaries for risk-level classification.
 * @property transactionSigning Configuration for transaction signing requirements.
 * @property modules Per-module policy rules keyed by module name.
 */
@JsonClass(generateAdapter = true)
data class PolicyConfig(
    @Json(name = "version")
    val version: Int = 1,

    @Json(name = "session_risk_thresholds")
    val sessionRiskThresholds: SessionRiskThresholds = SessionRiskThresholds(),

    @Json(name = "transaction_signing")
    val transactionSigning: TransactionSigning = TransactionSigning(),

    @Json(name = "modules")
    val modules: Map<String, ModulePolicy> = emptyMap()
) {

    /**
     * Score thresholds that determine the risk-level classification
     * for a session.
     *
     * @property trusted Minimum score to be considered "trusted".
     * @property moderate Minimum score to be considered "moderate".
     * @property low Minimum score to be considered "low".
     */
    @JsonClass(generateAdapter = true)
    data class SessionRiskThresholds(
        @Json(name = "trusted")
        val trusted: Int = 85,

        @Json(name = "moderate")
        val moderate: Int = 65,

        @Json(name = "low")
        val low: Int = 40
    )

    /**
     * Configuration for transaction signing behaviour.
     *
     * @property enabled Whether transaction signing is required.
     * @property algorithm The signing algorithm to use (e.g., "HMAC-SHA256").
     * @property requireHardwareKey Whether the signing key must be hardware-backed.
     */
    @JsonClass(generateAdapter = true)
    data class TransactionSigning(
        @Json(name = "enabled")
        val enabled: Boolean = true,

        @Json(name = "algorithm")
        val algorithm: String = "HMAC-SHA256",

        @Json(name = "require_hardware_key")
        val requireHardwareKey: Boolean = false
    )

    /**
     * Policy configuration for a single PMSS module.
     *
     * @property enabled Whether the module is active.
     * @property threatRules Mapping of threat class names to the action to take.
     * @property settings Additional module-specific settings.
     */
    @JsonClass(generateAdapter = true)
    data class ModulePolicy(
        @Json(name = "enabled")
        val enabled: Boolean = true,

        @Json(name = "threat_rules")
        val threatRules: Map<String, ThreatRule> = emptyMap(),

        @Json(name = "settings")
        val settings: Map<String, Any> = emptyMap()
    )

    /**
     * A single policy rule for a specific threat class.
     *
     * @property action The action to take when this threat is detected.
     * @property riskScoreImpact How many points this threat deducts from the session risk score.
     * @property cooldownMs Minimum time between duplicate events (millis) to avoid noise.
     */
    @JsonClass(generateAdapter = true)
    data class ThreatRule(
        @Json(name = "action")
        val action: PMSSAction = PMSSAction.REPORT,

        @Json(name = "risk_score_impact")
        val riskScoreImpact: Int = 10,

        @Json(name = "cooldown_ms")
        val cooldownMs: Long = 0L
    )

    companion object {
        /**
         * Returns a default policy configuration with sensible defaults
         * for all modules. Used when no remote configuration is available.
         *
         * These defaults mirror the built-in action map in [PolicyEngine]
         * and ensure that the SDK operates with meaningful threat rules
         * even in fully offline mode.
         */
        fun default(): PolicyConfig = PolicyConfig(
            version = 1,
            sessionRiskThresholds = SessionRiskThresholds(),
            transactionSigning = TransactionSigning(),
            modules = mapOf(
                "appshield" to ModulePolicy(
                    enabled = true,
                    threatRules = mapOf(
                        "frida_detected" to ThreatRule(action = PMSSAction.KILL, riskScoreImpact = 50),
                        "xposed_detected" to ThreatRule(action = PMSSAction.KILL, riskScoreImpact = 50),
                        "binary_tampered" to ThreatRule(action = PMSSAction.KILL, riskScoreImpact = 50),
                        "debugger_attached" to ThreatRule(action = PMSSAction.BLOCK, riskScoreImpact = 30),
                        "app_signature_mismatch" to ThreatRule(action = PMSSAction.BLOCK, riskScoreImpact = 30),
                        "virtual_space_detected" to ThreatRule(action = PMSSAction.BLOCK, riskScoreImpact = 30),
                        "emulator_detected" to ThreatRule(action = PMSSAction.WARN, riskScoreImpact = 20)
                    )
                ),
                "overlayshield" to ModulePolicy(
                    enabled = true,
                    threatRules = mapOf(
                        "overlay_detected" to ThreatRule(action = PMSSAction.WARN, riskScoreImpact = 20),
                        "accessibility_abuse" to ThreatRule(action = PMSSAction.WARN, riskScoreImpact = 20),
                        "tapjacking" to ThreatRule(action = PMSSAction.WARN, riskScoreImpact = 20),
                        "screen_recording" to ThreatRule(action = PMSSAction.REPORT, riskScoreImpact = 10),
                        "custom_keyboard" to ThreatRule(action = PMSSAction.REPORT, riskScoreImpact = 10)
                    )
                ),
                "ratshield" to ModulePolicy(
                    enabled = true,
                    threatRules = mapOf(
                        "known_rat_installed" to ThreatRule(action = PMSSAction.BLOCK, riskScoreImpact = 40),
                        "accessibility_rat" to ThreatRule(action = PMSSAction.BLOCK, riskScoreImpact = 35),
                        "c2_traffic" to ThreatRule(action = PMSSAction.WARN, riskScoreImpact = 25),
                        "process_injection" to ThreatRule(action = PMSSAction.BLOCK, riskScoreImpact = 30),
                        "remote_desktop_active" to ThreatRule(action = PMSSAction.WARN, riskScoreImpact = 20),
                        "device_admin_abuse" to ThreatRule(action = PMSSAction.WARN, riskScoreImpact = 20),
                        "suspicious_permissions" to ThreatRule(action = PMSSAction.REPORT, riskScoreImpact = 10),
                        "notification_listener_abuse" to ThreatRule(action = PMSSAction.WARN, riskScoreImpact = 20)
                    )
                ),
                "deviceshield" to ModulePolicy(
                    enabled = true,
                    threatRules = mapOf(
                        "root_detected" to ThreatRule(action = PMSSAction.BLOCK, riskScoreImpact = 30),
                        "os_outdated" to ThreatRule(action = PMSSAction.REPORT, riskScoreImpact = 10),
                        "sideloaded_app" to ThreatRule(action = PMSSAction.REPORT, riskScoreImpact = 10),
                        "no_screen_lock" to ThreatRule(action = PMSSAction.WARN, riskScoreImpact = 15),
                        "developer_options" to ThreatRule(action = PMSSAction.BLOCK, riskScoreImpact = 30),
                        "no_hsm" to ThreatRule(action = PMSSAction.REPORT, riskScoreImpact = 10),
                        "insecure_network" to ThreatRule(action = PMSSAction.WARN, riskScoreImpact = 15)
                    )
                )
            )
        )
    }
}
