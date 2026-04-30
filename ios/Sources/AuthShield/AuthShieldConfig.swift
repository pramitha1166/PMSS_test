// PMSS - PayMedia Mobile Security Suite
// AuthShieldConfig.swift - AuthShield module configuration
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation

/// Configuration for the AuthShield module.
///
/// Controls which authentication methods are enabled, FIDO relying party
/// settings, TOTP parameters, push notification behavior, and transaction
/// signing options.
///
/// ```swift
/// let config = AuthShieldConfig(
///     relyingPartyId: "example.com",
///     relyingPartyName: "Example Corp",
///     enableFido: true,
///     enableTotp: true,
///     enablePush: true
/// )
/// ```
public struct AuthShieldConfig: Sendable {

    // MARK: - FIDO Settings

    /// The FIDO2 Relying Party identifier (typically the domain name).
    ///
    /// Used by the platform authenticator for credential scoping.
    /// Example: `"example.com"`
    public let relyingPartyId: String

    /// The display name of the Relying Party.
    ///
    /// Shown to the user during registration and authentication prompts.
    public let relyingPartyName: String

    /// Whether FIDO2/WebAuthn authentication is enabled.
    public let enableFido: Bool

    /// Whether to prefer platform authenticator (Touch ID/Face ID) over
    /// security keys. Defaults to `true`.
    public let preferPlatformAuthenticator: Bool

    /// Whether to support discoverable (resident) credentials for
    /// passwordless authentication. Defaults to `true`.
    public let enableDiscoverableCredentials: Bool

    // MARK: - TOTP/HOTP Settings

    /// Whether TOTP/HOTP authentication is enabled.
    public let enableTotp: Bool

    /// The number of digits in generated OTP codes. Defaults to 6.
    public let totpDigits: Int

    /// The TOTP time step in seconds. Defaults to 30.
    public let totpPeriod: Int

    /// The HMAC algorithm for OTP generation. Defaults to `.sha1` for
    /// maximum compatibility with existing TOTP implementations.
    public let totpAlgorithm: OTPAlgorithm

    /// The number of time steps to tolerate when verifying TOTP codes.
    ///
    /// A tolerance of 1 means the code from the previous and next time
    /// step are also accepted. Defaults to 1.
    public let totpTolerance: Int

    // MARK: - Push Authentication Settings

    /// Whether push-based authentication is enabled.
    public let enablePush: Bool

    /// The duration in seconds before a push authentication challenge expires.
    /// Defaults to 120 seconds (2 minutes).
    public let pushChallengeExpiry: TimeInterval

    // MARK: - Cronto QR Settings

    /// Whether Cronto QR code authentication is enabled.
    public let enableCronto: Bool

    // MARK: - Transaction Signing Settings

    /// Whether PSD2 transaction signing is enabled.
    public let enableTransactionSigning: Bool

    /// Whether WYSIWYS (What You See Is What You Sign) enforcement is
    /// required for transaction signing. Defaults to `true`.
    public let enforceWysiwys: Bool

    // MARK: - Monitoring

    /// Whether to monitor for authentication anomalies (e.g., replay attacks).
    public let enableAnomalyDetection: Bool

    /// Interval in seconds between authentication integrity checks.
    /// Only relevant when anomaly detection is enabled. Defaults to 60.
    public let monitoringInterval: TimeInterval

    // MARK: - Initialization

    /// Creates an AuthShield configuration.
    ///
    /// - Parameters:
    ///   - relyingPartyId: FIDO2 RP identifier. Defaults to `"pmss.paymedia.lk"`.
    ///   - relyingPartyName: FIDO2 RP display name. Defaults to `"PMSS"`.
    ///   - enableFido: Enable FIDO2 authentication. Defaults to `true`.
    ///   - preferPlatformAuthenticator: Prefer platform authenticator. Defaults to `true`.
    ///   - enableDiscoverableCredentials: Enable discoverable credentials. Defaults to `true`.
    ///   - enableTotp: Enable TOTP/HOTP. Defaults to `true`.
    ///   - totpDigits: OTP digit count. Defaults to `6`.
    ///   - totpPeriod: TOTP time step in seconds. Defaults to `30`.
    ///   - totpAlgorithm: OTP HMAC algorithm. Defaults to `.sha1`.
    ///   - totpTolerance: TOTP verification tolerance in steps. Defaults to `1`.
    ///   - enablePush: Enable push authentication. Defaults to `true`.
    ///   - pushChallengeExpiry: Push challenge expiry in seconds. Defaults to `120`.
    ///   - enableCronto: Enable Cronto QR authentication. Defaults to `false`.
    ///   - enableTransactionSigning: Enable PSD2 transaction signing. Defaults to `true`.
    ///   - enforceWysiwys: Enforce WYSIWYS for transactions. Defaults to `true`.
    ///   - enableAnomalyDetection: Enable authentication anomaly detection. Defaults to `true`.
    ///   - monitoringInterval: Monitoring check interval. Defaults to `60`.
    public init(
        relyingPartyId: String = "pmss.paymedia.lk",
        relyingPartyName: String = "PMSS",
        enableFido: Bool = true,
        preferPlatformAuthenticator: Bool = true,
        enableDiscoverableCredentials: Bool = true,
        enableTotp: Bool = true,
        totpDigits: Int = 6,
        totpPeriod: Int = 30,
        totpAlgorithm: OTPAlgorithm = .sha1,
        totpTolerance: Int = 1,
        enablePush: Bool = true,
        pushChallengeExpiry: TimeInterval = 120,
        enableCronto: Bool = false,
        enableTransactionSigning: Bool = true,
        enforceWysiwys: Bool = true,
        enableAnomalyDetection: Bool = true,
        monitoringInterval: TimeInterval = 60
    ) {
        self.relyingPartyId = relyingPartyId
        self.relyingPartyName = relyingPartyName
        self.enableFido = enableFido
        self.preferPlatformAuthenticator = preferPlatformAuthenticator
        self.enableDiscoverableCredentials = enableDiscoverableCredentials
        self.enableTotp = enableTotp
        self.totpDigits = max(6, min(8, totpDigits))
        self.totpPeriod = max(15, min(60, totpPeriod))
        self.totpAlgorithm = totpAlgorithm
        self.totpTolerance = max(0, min(3, totpTolerance))
        self.enablePush = enablePush
        self.pushChallengeExpiry = max(30, min(300, pushChallengeExpiry))
        self.enableCronto = enableCronto
        self.enableTransactionSigning = enableTransactionSigning
        self.enforceWysiwys = enforceWysiwys
        self.enableAnomalyDetection = enableAnomalyDetection
        self.monitoringInterval = max(10, monitoringInterval)
    }

    /// Default configuration with all authentication methods enabled.
    public static let `default` = AuthShieldConfig()
}

// MARK: - OTP Algorithm

/// HMAC algorithm used for OTP code generation.
///
/// SHA-1 is the default for maximum compatibility with existing TOTP
/// implementations (RFC 6238). SHA-256 and SHA-512 offer stronger
/// security but require server support.
public enum OTPAlgorithm: String, Codable, Sendable {
    /// HMAC-SHA1 (default, maximum compatibility).
    case sha1 = "SHA1"

    /// HMAC-SHA256 (stronger, requires server support).
    case sha256 = "SHA256"

    /// HMAC-SHA512 (strongest, requires server support).
    case sha512 = "SHA512"
}
