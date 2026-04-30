// PMSS - PayMedia Mobile Security Suite
// PolicyEngineTests.swift - Tests for the policy evaluation engine
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import Core

final class PolicyEngineTests: XCTestCase {

    // MARK: - Default Policy Evaluation

    func testDefaultPolicyFridaIsKill() async {
        let engine = PolicyEngine.shared

        // Reset to default policy
        await engine.updatePolicy(.default)

        let action = await engine.evaluate(module: .appShield, threatClass: .fridaDetected).action
        XCTAssertEqual(action, .kill, "Frida detection should result in kill action")
    }

    func testDefaultPolicyDebuggerIsBlock() async {
        let engine = PolicyEngine.shared
        await engine.updatePolicy(.default)

        let action = await engine.evaluate(module: .appShield, threatClass: .debuggerAttached).action
        XCTAssertEqual(action, .block, "Debugger detection should result in block action")
    }

    func testDefaultPolicyJailbreakIsBlock() async {
        let engine = PolicyEngine.shared
        await engine.updatePolicy(.default)

        let action = await engine.evaluate(module: .deviceShield, threatClass: .jailbreakDetected).action
        XCTAssertEqual(action, .block, "Jailbreak detection should result in block action")
    }

    func testDefaultPolicyEmulatorIsWarn() async {
        let engine = PolicyEngine.shared
        await engine.updatePolicy(.default)

        let action = await engine.evaluate(module: .appShield, threatClass: .emulatorDetected).action
        XCTAssertEqual(action, .warn, "Emulator detection should result in warn action")
    }

    func testDefaultPolicyCustomKeyboardIsReport() async {
        let engine = PolicyEngine.shared
        await engine.updatePolicy(.default)

        let action = await engine.evaluate(module: .overlayShield, threatClass: .customKeyboard).action
        XCTAssertEqual(action, .report, "Custom keyboard should result in report action")
    }

    // MARK: - Unknown Rule Fallback

    func testUnknownRuleFallsBackToReport() async {
        let engine = PolicyEngine.shared

        // Create a policy with no rules
        let emptyPolicy = PolicyConfig(
            policyId: "test-empty",
            rules: [],
            globalSettings: GlobalSettings()
        )
        await engine.updatePolicy(emptyPolicy)

        let action = await engine.evaluate(module: .appShield, threatClass: .fridaDetected).action
        XCTAssertEqual(action, .report, "Unknown rules should default to report")
    }

    // MARK: - Disabled Rules

    func testDisabledRuleReturnsAllow() async {
        let engine = PolicyEngine.shared

        let policy = PolicyConfig(
            policyId: "test-disabled",
            rules: [
                PolicyRule(
                    module: .appShield,
                    threatClass: .fridaDetected,
                    action: .kill,
                    severity: .critical,
                    enabled: false
                )
            ]
        )

        await engine.updatePolicy(policy)

        let action = await engine.evaluate(module: .appShield, threatClass: .fridaDetected).action
        XCTAssertEqual(action, .allow, "Disabled rules should return allow")
    }

    // MARK: - Custom Policy

    func testCustomPolicyOverridesDefault() async {
        let engine = PolicyEngine.shared

        let customPolicy = PolicyConfig(
            policyId: "test-custom",
            rules: [
                PolicyRule(
                    module: .appShield,
                    threatClass: .fridaDetected,
                    action: .warn,
                    severity: .medium,
                    enabled: true
                )
            ]
        )

        await engine.updatePolicy(customPolicy)

        let action = await engine.evaluate(module: .appShield, threatClass: .fridaDetected).action
        XCTAssertEqual(action, .warn, "Custom policy should override default")
    }

    // MARK: - Rule Lookup

    func testEvaluateRuleReturnsMatchingRule() async {
        let engine = PolicyEngine.shared
        await engine.updatePolicy(.default)

        let rule = await engine.evaluateRule(module: .appShield, threatClass: .fridaDetected)
        XCTAssertNotNil(rule, "Should find a rule for fridaDetected in default policy")
        XCTAssertEqual(rule?.action, .kill)
        XCTAssertEqual(rule?.severity, .critical)
        XCTAssertTrue(rule?.enabled ?? false)
    }

    func testEvaluateRuleReturnsNilForUnknown() async {
        let engine = PolicyEngine.shared

        let emptyPolicy = PolicyConfig(
            policyId: "test-empty",
            rules: []
        )
        await engine.updatePolicy(emptyPolicy)

        let rule = await engine.evaluateRule(module: .appShield, threatClass: .fridaDetected)
        XCTAssertNil(rule, "Should return nil for rules not in the policy")
    }

    // MARK: - Policy Update

    func testPolicyUpdateRebuildsLookup() async {
        let engine = PolicyEngine.shared

        // Set a policy where fridaDetected is warn
        let policy1 = PolicyConfig(
            policyId: "test-v1",
            rules: [
                PolicyRule(module: .appShield, threatClass: .fridaDetected, action: .warn, severity: .medium)
            ]
        )
        await engine.updatePolicy(policy1)
        let action1 = await engine.evaluate(module: .appShield, threatClass: .fridaDetected).action
        XCTAssertEqual(action1, .warn)

        // Update to a policy where fridaDetected is block
        let policy2 = PolicyConfig(
            policyId: "test-v2",
            rules: [
                PolicyRule(module: .appShield, threatClass: .fridaDetected, action: .block, severity: .high)
            ]
        )
        await engine.updatePolicy(policy2)
        let action2 = await engine.evaluate(module: .appShield, threatClass: .fridaDetected).action
        XCTAssertEqual(action2, .block, "Policy update should replace previous rules")
    }

    // MARK: - Global Settings

    func testKillOnCriticalSetting() async {
        let engine = PolicyEngine.shared
        await engine.updatePolicy(.default)

        let shouldKill = await engine.shouldKillOnCritical()
        XCTAssertTrue(shouldKill, "Default policy should have killOnCritical enabled")
    }

    func testRefreshInterval() async {
        let engine = PolicyEngine.shared

        let policy = PolicyConfig(
            policyId: "test-interval",
            rules: [],
            globalSettings: GlobalSettings(refreshIntervalSeconds: 1800)
        )
        await engine.updatePolicy(policy)

        let interval = await engine.refreshInterval()
        XCTAssertEqual(interval, 1800, "Refresh interval should match global settings")
    }

    // MARK: - Current Policy

    func testCurrentPolicyReturnsLatest() async {
        let engine = PolicyEngine.shared

        let policy = PolicyConfig(
            policyId: "test-latest",
            rules: []
        )
        await engine.updatePolicy(policy)

        let current = await engine.currentPolicy()
        XCTAssertEqual(current.policyId, "test-latest")
    }

    // MARK: - Policy Config

    func testPolicyConfigDefaultFactory() {
        let defaultPolicy = PolicyConfig.default
        XCTAssertEqual(defaultPolicy.policyId, "default-embedded-v1")
        XCTAssertEqual(defaultPolicy.version, "2.0")
        XCTAssertFalse(defaultPolicy.rules.isEmpty, "Default policy should have rules")
        XCTAssertTrue(defaultPolicy.globalSettings.reportingEnabled)
    }

    func testPolicyConfigCodable() throws {
        let policy = PolicyConfig(
            policyId: "test-codable",
            rules: [
                PolicyRule(
                    module: .appShield,
                    threatClass: .fridaDetected,
                    action: .kill,
                    severity: .critical
                )
            ],
            globalSettings: GlobalSettings(
                reportingEnabled: true,
                reportingEndpoint: "https://example.com/events",
                refreshIntervalSeconds: 900,
                killOnCritical: true
            )
        )

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(policy)

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let decoded = try decoder.decode(PolicyConfig.self, from: data)

        XCTAssertEqual(decoded.policyId, policy.policyId)
        XCTAssertEqual(decoded.version, policy.version)
        XCTAssertEqual(decoded.rules.count, 1)
        XCTAssertEqual(decoded.rules.first?.action, .kill)
        XCTAssertEqual(decoded.globalSettings.refreshIntervalSeconds, 900)
    }

    // MARK: - F9: PolicyDecision / cooldown action leak

    /// A fresh evaluation must return `shouldReport == true` so telemetry
    /// is emitted. This is the "cold" path — no cooldown in effect.
    func testEvaluateColdPathReportsByDefault() async {
        let engine = PolicyEngine.shared
        await engine.updatePolicy(.default)

        let decision = await engine.evaluate(module: .appShield, threatClass: .fridaDetected)
        XCTAssertEqual(decision.action, .kill)
        XCTAssertTrue(
            decision.shouldReport,
            "Cold-path evaluation must emit telemetry (shouldReport == true)"
        )
    }

    /// Even when a rule is disabled, the decision must wrap the action plus
    /// `shouldReport`. The action must NOT silently become `.allow` for
    /// enforcement purposes in any cooldown scenario — the lastActionCache
    /// preserves the last enforced action for cooldown reuse.
    func testDisabledRuleReturnsAllowDecision() async {
        let engine = PolicyEngine.shared

        let policy = PolicyConfig(
            policyId: "test-f9-disabled",
            rules: [
                PolicyRule(
                    module: .appShield,
                    threatClass: .fridaDetected,
                    action: .kill,
                    severity: .critical,
                    enabled: false
                )
            ]
        )
        await engine.updatePolicy(policy)

        let decision = await engine.evaluate(module: .appShield, threatClass: .fridaDetected)
        XCTAssertEqual(decision.action, .allow)
        XCTAssertTrue(decision.shouldReport)
    }

    /// After an evaluation, the engine must remember the last enforced
    /// action. A future cooldown layer can read this to return the cached
    /// action (NOT `.allow`), preventing the "cooldown action leak".
    func testEvaluatePopulatesLastActionCache() async {
        let engine = PolicyEngine.shared
        await engine.updatePolicy(.default)

        _ = await engine.evaluate(module: .appShield, threatClass: .fridaDetected)
        let cached = await engine.lastEnforcedAction(
            module: .appShield,
            threatClass: .fridaDetected
        )
        XCTAssertEqual(cached, .kill, "Last-enforced action must be cached after evaluate")
    }

    /// `resetRiskScore` must clear the action cache so a new session starts
    /// clean (internal-only API — F12).
    func testResetRiskScoreClearsLastActionCache() async {
        let engine = PolicyEngine.shared
        await engine.updatePolicy(.default)

        _ = await engine.evaluate(module: .appShield, threatClass: .fridaDetected)
        let cachedBefore = await engine.lastEnforcedAction(
            module: .appShield,
            threatClass: .fridaDetected
        )
        XCTAssertNotNil(cachedBefore)

        await engine.resetRiskScore()

        let cachedAfter = await engine.lastEnforcedAction(
            module: .appShield,
            threatClass: .fridaDetected
        )
        XCTAssertNil(cachedAfter, "Cache should be cleared after resetRiskScore")
    }

    /// `PolicyDecision` value equality — sanity check for the new type.
    func testPolicyDecisionEquality() {
        let a = PolicyDecision(action: .kill, shouldReport: true)
        let b = PolicyDecision(action: .kill, shouldReport: true)
        let c = PolicyDecision(action: .kill, shouldReport: false)
        XCTAssertEqual(a, b)
        XCTAssertNotEqual(a, c)
    }

    // MARK: - Cleanup

    override func tearDown() async throws {
        // Reset to default policy after each test
        await PolicyEngine.shared.updatePolicy(.default)
        await PolicyEngine.shared.resetRiskScore()
    }
}
