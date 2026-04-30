// PMSS - PayMedia Mobile Security Suite
// AppShieldCrossCheckReporter.swift - F7 tampering reporter hook
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core

/// Fire-and-forget bridge that emits a `configTampering` ThreatEvent
/// when a native HMAC cross-check fails or diverges from the Swift
/// verdict. Detectors are pure structs — they must not `await`, so
/// we dispatch a detached `Task` to the PMSS singleton.
///
/// The reporter is a no-op if the SDK has not been initialised (e.g.
/// during unit tests that exercise detectors in isolation).
enum AppShieldCrossCheckReporter {

    static func emitTampering(module: String, reason: String) {
        // Avoid blocking the caller or holding the detector's stack.
        Task.detached(priority: .utility) {
            guard PMSS.shared.isInitialized else { return }
            let decision = await PolicyEngine.shared.evaluate(
                module: .appShield,
                threatClass: .configTampering
            )
            let event = PMSS.shared.createThreatEvent(
                module: .appShield,
                threatClass: .configTampering,
                severity: .high,
                actionTaken: decision.action,
                offenderPkg: "\(module):\(reason)"
            )
            await PMSS.shared.reportThreat(event)
        }
    }
}
