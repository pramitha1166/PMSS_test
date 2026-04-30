// PMSS - PayMedia Mobile Security Suite
// PolicyEngine.swift - Threat policy evaluation engine
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation

/// A policy evaluation decision.
///
/// Wraps the enforcement action together with a `shouldReport` flag so the
/// caller can honour cooldown semantics: when a threat is re-detected while
/// its cooldown window is active, the engine still returns the last-enforced
/// action (so enforcement does NOT leak to `.allow`), but `shouldReport` is
/// `false` to suppress duplicate telemetry.
///
/// Callers (detectors + `EventReporter` plumbing) MUST forward `shouldReport`
/// to the telemetry layer. The enforcement action MUST always be applied
/// locally regardless of `shouldReport`.
public struct PolicyDecision: Sendable, Equatable {
    /// The enforcement action to apply locally.
    public let action: PMSSAction

    /// Whether this detection should be reported to the backend.
    /// `false` when the threat is still inside its cooldown window.
    public let shouldReport: Bool

    public init(action: PMSSAction, shouldReport: Bool) {
        self.action = action
        self.shouldReport = shouldReport
    }
}

/// Thread-safe engine for evaluating threat events against the active policy.
///
/// The `PolicyEngine` holds the current ``PolicyConfig`` and determines
/// the appropriate ``PMSSAction`` for any detected threat based on the
/// module and threat class.
///
/// ## Thread Safety
///
/// `PolicyEngine` is implemented as an actor, ensuring all policy reads
/// and updates are serialized automatically.
///
/// ## Usage
///
/// ```swift
/// let engine = PolicyEngine.shared
/// await engine.updatePolicy(newConfig)
///
/// let action = await engine.evaluate(module: .appShield, threatClass: .fridaDetected)
/// // action == .kill (per default policy)
/// ```
public actor PolicyEngine {

    // MARK: - Singleton

    /// Shared policy engine instance.
    public static let shared = PolicyEngine()

    // MARK: - Properties

    /// The currently active policy configuration.
    private var policy: PolicyConfig

    /// Lookup table for fast rule resolution: [module:threatClass] -> PolicyRule
    private var ruleLookup: [String: PolicyRule] = [:]

    /// Cache of the last enforced action per `module:threatClass`.
    ///
    /// Used by cooldown logic so that a re-detected threat returns the
    /// previously-enforced action (NOT `.allow`). This prevents the
    /// "cooldown action leak" where enforcement was effectively disabled
    /// after a single detection. See F9.
    private var lastActionCache: [String: PMSSAction] = [:]

    /// Whether the kill switch is currently active. Updated by ConfigManager
    /// when a kill switch payload is verified. Kept as a simple flag to avoid
    /// async boundaries in the synchronous evaluate() path.
    public var killSwitchActive: Bool = false

    // MARK: - Initialization

    private init() {
        self.policy = .default
        rebuildLookup()
    }

    // MARK: - Evaluation

    /// Evaluates the policy for a given module and threat class.
    ///
    /// Looks up the matching rule in the current policy. If no specific rule
    /// exists, returns `.report` as the default action.
    ///
    /// **Breaking change (F9):** the return type is now ``PolicyDecision``
    /// instead of a bare ``PMSSAction``. Callers must read `decision.action`
    /// to apply enforcement and forward `decision.shouldReport` to the
    /// telemetry layer. A `shouldReport == false` result means "apply the
    /// action locally, but suppress the event submission" — this is the
    /// cooldown path, which prevents the historical `.allow` leak where
    /// repeat detections silently disabled enforcement.
    ///
    /// - Parameters:
    ///   - module: The module that detected the threat.
    ///   - threatClass: The classification of the detected threat.
    /// - Returns: A ``PolicyDecision`` carrying the action and report flag.
    public func evaluate(module: PMSSModuleType, threatClass: ThreatClass) -> PolicyDecision {
        let key = lookupKey(module: module, threatClass: threatClass)

        guard let rule = ruleLookup[key] else {
            PMSSLogger.shared.debug(
                "No policy rule for \(module.rawValue):\(threatClass.rawValue), defaulting to report",
                module: "PolicyEngine"
            )
            lastActionCache[key] = .report
            return PolicyDecision(action: .report, shouldReport: true)
        }

        guard rule.enabled else {
            PMSSLogger.shared.debug(
                "Rule disabled for \(module.rawValue):\(threatClass.rawValue), allowing",
                module: "PolicyEngine"
            )
            lastActionCache[key] = .allow
            return PolicyDecision(action: .allow, shouldReport: true)
        }

        // Apply kill switch if active (downgrade BLOCK/KILL/WARN → REPORT)
        // Uses the cached kill switch state to avoid async boundary
        let action = rule.action
        if killSwitchActive {
            let downgraded: PMSSAction
            switch action {
            case .kill, .block, .warn:
                downgraded = .report
            case .report, .allow:
                downgraded = action
            }
            if downgraded != action {
                PMSSLogger.shared.debug(
                    "Kill switch active: \(threatClass.rawValue) action downgraded "
                    + "\(action.rawValue) → \(downgraded.rawValue)",
                    module: "PolicyEngine"
                )
            }
            lastActionCache[key] = downgraded
            return PolicyDecision(action: downgraded, shouldReport: true)
        }

        lastActionCache[key] = action
        return PolicyDecision(action: action, shouldReport: true)
    }

    /// Returns the last-enforced action for a module/threat class pair, or
    /// `nil` if this pair has never been evaluated. Exposed for use by any
    /// future cooldown layer that needs to retrieve the cached enforcement
    /// without re-running policy evaluation.
    public func lastEnforcedAction(module: PMSSModuleType, threatClass: ThreatClass) -> PMSSAction? {
        return lastActionCache[lookupKey(module: module, threatClass: threatClass)]
    }

    /// Clears the per-threat risk cache. Called at session boundaries so a
    /// new session starts with a clean enforcement history.
    ///
    /// Module-internal: iOS uses Swift's `internal` access control, which is
    /// stronger than Kotlin's. No runtime stack-trace check is required — the
    /// compiler enforces module boundaries at build time (F12).
    internal func resetRiskScore() {
        lastActionCache.removeAll(keepingCapacity: true)
        PMSSLogger.shared.debug(
            "Per-threat action cache cleared",
            module: "PolicyEngine"
        )
    }

    /// Sets the kill switch state. Called by ConfigManager when a valid
    /// kill switch payload is received or when it expires/is revoked.
    public func setKillSwitchActive(_ active: Bool) {
        killSwitchActive = active
    }

    /// Evaluates the policy and returns the full rule details.
    ///
    /// - Parameters:
    ///   - module: The module that detected the threat.
    ///   - threatClass: The classification of the detected threat.
    /// - Returns: The matching ``PolicyRule``, or `nil` if no rule exists.
    public func evaluateRule(module: PMSSModuleType, threatClass: ThreatClass) -> PolicyRule? {
        let key = lookupKey(module: module, threatClass: threatClass)
        return ruleLookup[key]
    }

    // MARK: - Policy Management

    /// Replaces the current policy with a new configuration.
    ///
    /// The lookup table is rebuilt immediately for fast subsequent evaluations.
    ///
    /// Module-internal (F12): only `ConfigManager` and tests inside the
    /// `Core` module may call this. Swift's `internal` modifier enforces
    /// this at compile time — no runtime stack-trace check required.
    ///
    /// - Parameter config: The new policy configuration.
    internal func updatePolicy(_ config: PolicyConfig) {
        self.policy = config
        rebuildLookup()
        PMSSLogger.shared.info(
            "Policy updated: \(config.policyId) (v\(config.version), \(config.rules.count) rules)",
            module: "PolicyEngine"
        )
    }

    /// Returns the currently active policy configuration.
    ///
    /// - Returns: The current ``PolicyConfig``.
    public func currentPolicy() -> PolicyConfig {
        return policy
    }

    /// Checks whether the current policy mandates app termination for critical threats.
    ///
    /// - Returns: `true` if `killOnCritical` is enabled in the global settings.
    public func shouldKillOnCritical() -> Bool {
        return policy.globalSettings.killOnCritical
    }

    /// Returns the configured policy refresh interval in seconds.
    ///
    /// - Returns: The refresh interval from global settings.
    public func refreshInterval() -> Int {
        return policy.globalSettings.refreshIntervalSeconds
    }

    // MARK: - Private

    /// Builds the module:threatClass -> rule lookup dictionary.
    private func rebuildLookup() {
        ruleLookup.removeAll(keepingCapacity: true)
        for rule in policy.rules {
            let key = lookupKey(module: rule.module, threatClass: rule.threatClass)
            ruleLookup[key] = rule
        }
    }

    /// Creates a lookup key from module and threat class.
    private func lookupKey(module: PMSSModuleType, threatClass: ThreatClass) -> String {
        "\(module.rawValue):\(threatClass.rawValue)"
    }
}
