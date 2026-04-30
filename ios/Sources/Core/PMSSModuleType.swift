// PMSS - PayMedia Mobile Security Suite
// PMSSModuleType.swift - Module type enumeration
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation

/// Identifies each security module within the PMSS suite.
///
/// Each module targets a specific threat domain. Modules can be selectively
/// enabled during SDK initialization via ``PMSSConfig/modules``.
public enum PMSSModuleType: String, Codable, CaseIterable, Sendable, Hashable {
    /// Application integrity: tampering, hooking, and code injection detection.
    case appShield

    /// Overlay and screen capture: overlay attacks, tapjacking, screen recording.
    case overlayShield

    /// Remote access trojan detection and suspicious remote control monitoring.
    case ratShield

    /// Device security posture: jailbreak, OS version, screen lock, developer options.
    case deviceShield

    /// Cryptographic channel integrity: TLS, certificate pinning, network security.
    case cryptoShield

    /// Authentication integrity: replay attacks, credential compromise detection.
    case authShield

    /// Biometric authentication validation and spoofing detection.
    case biometricShield

    /// Orchestration layer coordinating all shield modules.
    case orchestration

    /// A set containing all available module types.
    public static var all: Set<PMSSModuleType> {
        Set(PMSSModuleType.allCases)
    }
}
