// PMSS - PayMedia Mobile Security Suite
// ThreatClass.swift - Threat classification taxonomy
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation

/// Comprehensive taxonomy of security threats detected by the PMSS SDK.
///
/// Each threat class corresponds to a specific attack vector or security concern.
/// Threat classes are shared across iOS and Android platforms to maintain a
/// consistent canonical schema for the telemetry backend.
///
/// ## Categories
///
/// - **App Integrity**: `fridaDetected`, `xposedDetected`, `debuggerAttached`,
///   `appSignatureMismatch`, `emulatorDetected`, `binaryTampered`
/// - **Overlay / Screen**: `overlayDetected`, `accessibilityAbuse`, `tapjacking`,
///   `screenRecording`, `customKeyboard`
/// - **Remote Access**: `knownRatInstalled`, `accessibilityRat`, `c2Traffic`,
///   `processInjection`, `remoteDesktopActive`
/// - **Device Posture**: `deviceAdminAbuse`, `suspiciousPermissions`, `rootDetected`,
///   `jailbreakDetected`, `osOutdated`, `sideloadedApp`, `noScreenLock`,
///   `developerOptions`, `noHsm`, `insecureNetwork`
/// - **Attestation / Crypto**: `playIntegrityFail`, `appAttestFail`, `tlsDowngrade`,
///   `certPinFailure`, `cleartextTraffic`
/// - **Authentication**: `authFailure`, `credentialCompromised`, `replayAttack`,
///   `biometricSpoof`, `behaviouralAnomaly`
public enum ThreatClass: String, Codable, CaseIterable, Sendable {
    // MARK: - App Integrity

    /// Frida dynamic instrumentation framework detected.
    case fridaDetected

    /// Xposed framework detected (primarily Android, included for schema parity).
    case xposedDetected

    /// A debugger is attached to the process.
    case debuggerAttached

    /// Application code signature does not match the expected identity.
    case appSignatureMismatch

    /// Running inside an emulator or simulator.
    case emulatorDetected

    /// Application binary has been modified or tampered with.
    case binaryTampered

    /// C function symbols have been hooked via fishhook-style rebinding.
    case symbolHookDetected

    /// Function prologues have been patched by MSHookFunction/Substrate.
    case msHookDetected

    // MARK: - Overlay / Screen

    /// An overlay window has been detected above the application.
    case overlayDetected

    /// Accessibility services are being abused for malicious interaction.
    case accessibilityAbuse

    /// Touch events may be intercepted by an overlay (tapjacking).
    case tapjacking

    /// Screen is being recorded or mirrored.
    case screenRecording

    /// A non-system keyboard is active, potential keylogger.
    case customKeyboard

    // MARK: - Remote Access

    /// A known remote access trojan (RAT) application is installed.
    case knownRatInstalled

    /// Accessibility-based remote access tool detected.
    case accessibilityRat

    /// Command-and-control network traffic pattern detected.
    case c2Traffic

    /// Foreign code has been injected into the process.
    case processInjection

    /// Remote desktop or screen sharing session is active.
    case remoteDesktopActive

    // MARK: - Device Posture

    /// Device admin privileges are being abused.
    case deviceAdminAbuse

    /// Suspicious or dangerous permissions detected.
    case suspiciousPermissions

    /// Device is rooted (Android).
    case rootDetected

    /// Device is jailbroken (iOS).
    case jailbreakDetected

    /// Operating system version is outdated and has known vulnerabilities.
    case osOutdated

    /// Application was installed from an untrusted source.
    case sideloadedApp

    /// Device does not have a screen lock configured.
    case noScreenLock

    /// Developer options are enabled on the device.
    case developerOptions

    /// Hardware security module (Secure Enclave/StrongBox) is unavailable.
    case noHsm

    /// Device is connected to an insecure network.
    case insecureNetwork

    // MARK: - Attestation / Crypto

    /// Google Play Integrity attestation failed (Android).
    case playIntegrityFail

    /// Apple App Attest validation failed (iOS).
    case appAttestFail

    /// TLS connection was downgraded to a weaker protocol.
    case tlsDowngrade

    /// Certificate pinning validation failed.
    case certPinFailure

    /// Cleartext (non-TLS) network traffic detected.
    case cleartextTraffic

    // MARK: - Authentication

    /// Authentication attempt failed.
    case authFailure

    /// User credentials may be compromised.
    case credentialCompromised

    /// A replay attack on authentication tokens was detected.
    case replayAttack

    /// Biometric authentication spoofing attempt detected.
    case biometricSpoof

    /// Behavioural anomaly detected in user interaction patterns.
    case behaviouralAnomaly

    // MARK: - SDK Lifecycle

    /// Remote kill switch was activated (enforcement downgraded to REPORT).
    case sdkKillSwitchActivated

    /// A signed config or kill-switch payload was malformed or had an invalid
    /// signature — strong evidence of on-device tampering or an active MITM.
    case configTampering
}
