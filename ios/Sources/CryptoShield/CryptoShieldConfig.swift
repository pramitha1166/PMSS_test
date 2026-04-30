// PMSS - PayMedia Mobile Security Suite
// CryptoShieldConfig.swift - CryptoShield module configuration
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation

/// Configuration for the CryptoShield module.
///
/// Controls TLS enforcement, certificate pinning, cipher suite restrictions,
/// and secure storage behavior.
///
/// ```swift
/// let config = CryptoShieldConfig(
///     minimumTLSVersion: .v1_3,
///     pinnedDomains: [
///         PinnedDomain(
///             hostname: "api.paymedia.lk",
///             spkiHashes: ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="],
///             includeSubdomains: true
///         )
///     ]
/// )
/// ```
public struct CryptoShieldConfig: Sendable {

    // MARK: - TLS Configuration

    /// The minimum TLS protocol version allowed for SDK network connections.
    ///
    /// Defaults to `.v1_3`. Any connection negotiated below this version
    /// will be reported as a ``ThreatClass/tlsDowngrade`` event.
    public let minimumTLSVersion: TLSVersion

    /// Whether to validate App Transport Security settings at runtime.
    ///
    /// When `true`, the module checks `Info.plist` for insecure ATS
    /// exceptions (e.g., `NSAllowsArbitraryLoads`) and reports them.
    /// Defaults to `true`.
    public let enableATSValidation: Bool

    /// Whether to enforce TLS version monitoring on active connections.
    ///
    /// When `true`, the module monitors `URLSession` tasks to detect
    /// TLS downgrades. Defaults to `true`.
    public let enableTLSEnforcement: Bool

    // MARK: - Certificate Pinning

    /// Domains with pinned certificate SPKI hashes.
    ///
    /// Each ``PinnedDomain`` specifies the hostname, one or more SPKI
    /// SHA-256 hashes, and whether to include subdomains.
    public let pinnedDomains: [PinnedDomain]

    /// Whether to enable certificate pinning validation.
    ///
    /// When `true`, the ``CertificatePinManager`` validates server
    /// certificates against configured pins. Defaults to `true`.
    public let enableCertificatePinning: Bool

    // MARK: - Secure Channel

    /// Whether to enable application-layer encryption via ``SecureChannel``.
    ///
    /// When `true`, the module provides an additional encryption layer
    /// above TLS using ECDH key agreement and AES-256-GCM. Defaults to `true`.
    public let enableSecureChannel: Bool

    /// The maximum age in seconds for a nonce to be considered valid.
    ///
    /// Used for replay prevention. Messages with a timestamp older
    /// than this value are rejected. Defaults to 30 seconds.
    public let replayWindowSeconds: TimeInterval

    /// The maximum number of nonces to retain in the replay cache.
    ///
    /// Once the cache reaches this size, the oldest entries are evicted.
    /// Defaults to 10,000.
    public let maxNonceCacheSize: Int

    // MARK: - Secure Storage

    /// Whether to enable the secure Keychain-backed storage subsystem.
    ///
    /// When `true`, the module provides encrypted key-value storage
    /// via ``SecureStorage``. Defaults to `true`.
    public let enableSecureStorage: Bool

    /// Whether to enable the encrypted SQLite database for event queuing.
    ///
    /// When `true`, ``SecureDatabase`` is available for persistent
    /// encrypted storage. Defaults to `true`.
    public let enableSecureDatabase: Bool

    // MARK: - Memory Protection

    /// Whether to enable memory protection features.
    ///
    /// When `true`, the module monitors and clears sensitive data from
    /// memory on app backgrounding and provides auto-zeroing wrappers.
    /// Defaults to `true`.
    public let enableMemoryProtection: Bool

    /// The delay in seconds before clearing the clipboard after
    /// sensitive content is detected.
    ///
    /// Defaults to 60 seconds.
    public let clipboardClearDelay: TimeInterval

    // MARK: - Scanning

    /// Whether to enable periodic security scanning.
    ///
    /// When `true`, the module periodically re-validates TLS settings
    /// and certificate pins. Defaults to `true`.
    public let enablePeriodicScanning: Bool

    /// The interval in seconds between periodic security scans.
    ///
    /// Only applicable when ``enablePeriodicScanning`` is `true`.
    /// Defaults to 60 seconds. Minimum value is 10 seconds.
    public let scanInterval: TimeInterval

    // MARK: - Initialization

    /// Creates a CryptoShield configuration.
    ///
    /// - Parameters:
    ///   - minimumTLSVersion: Minimum TLS version. Defaults to `.v1_3`.
    ///   - enableATSValidation: Validate ATS settings. Defaults to `true`.
    ///   - enableTLSEnforcement: Monitor TLS versions. Defaults to `true`.
    ///   - pinnedDomains: Certificate-pinned domains. Defaults to empty.
    ///   - enableCertificatePinning: Enable cert pinning. Defaults to `true`.
    ///   - enableSecureChannel: Enable app-layer encryption. Defaults to `true`.
    ///   - replayWindowSeconds: Nonce validity window. Defaults to 30.
    ///   - maxNonceCacheSize: Max nonce cache entries. Defaults to 10,000.
    ///   - enableSecureStorage: Enable Keychain storage. Defaults to `true`.
    ///   - enableSecureDatabase: Enable encrypted SQLite. Defaults to `true`.
    ///   - enableMemoryProtection: Enable memory protection. Defaults to `true`.
    ///   - clipboardClearDelay: Clipboard clear delay in seconds. Defaults to 60.
    ///   - enablePeriodicScanning: Enable periodic scans. Defaults to `true`.
    ///   - scanInterval: Scan interval in seconds. Defaults to 60.
    public init(
        minimumTLSVersion: TLSVersion = .v1_3,
        enableATSValidation: Bool = true,
        enableTLSEnforcement: Bool = true,
        pinnedDomains: [PinnedDomain] = [],
        enableCertificatePinning: Bool = true,
        enableSecureChannel: Bool = true,
        replayWindowSeconds: TimeInterval = 30,
        maxNonceCacheSize: Int = 10_000,
        enableSecureStorage: Bool = true,
        enableSecureDatabase: Bool = true,
        enableMemoryProtection: Bool = true,
        clipboardClearDelay: TimeInterval = 60,
        enablePeriodicScanning: Bool = true,
        scanInterval: TimeInterval = 60
    ) {
        self.minimumTLSVersion = minimumTLSVersion
        self.enableATSValidation = enableATSValidation
        self.enableTLSEnforcement = enableTLSEnforcement
        self.pinnedDomains = pinnedDomains
        self.enableCertificatePinning = enableCertificatePinning
        self.enableSecureChannel = enableSecureChannel
        self.replayWindowSeconds = max(5, replayWindowSeconds)
        self.maxNonceCacheSize = max(100, maxNonceCacheSize)
        self.enableSecureStorage = enableSecureStorage
        self.enableSecureDatabase = enableSecureDatabase
        self.enableMemoryProtection = enableMemoryProtection
        self.clipboardClearDelay = max(5, clipboardClearDelay)
        self.enablePeriodicScanning = enablePeriodicScanning
        self.scanInterval = max(10, scanInterval)
    }

    /// Default configuration with all features enabled and no pinned domains.
    public static let `default` = CryptoShieldConfig()
}

// MARK: - TLS Version

/// Supported TLS protocol versions for enforcement.
public enum TLSVersion: String, Codable, Sendable, Comparable {
    /// TLS 1.0 (deprecated, should not be used).
    case v1_0 = "1.0"

    /// TLS 1.1 (deprecated, should not be used).
    case v1_1 = "1.1"

    /// TLS 1.2.
    case v1_2 = "1.2"

    /// TLS 1.3 (recommended minimum).
    case v1_3 = "1.3"

    /// Numeric rank for ordering.
    private var rank: Int {
        switch self {
        case .v1_0: return 0
        case .v1_1: return 1
        case .v1_2: return 2
        case .v1_3: return 3
        }
    }

    public static func < (lhs: TLSVersion, rhs: TLSVersion) -> Bool {
        lhs.rank < rhs.rank
    }

    /// Returns the corresponding `tls_protocol_version_t` value.
    @available(iOS 13.0, *)
    public var protocolVersion: tls_protocol_version_t {
        switch self {
        case .v1_0: return .TLSv10
        case .v1_1: return .TLSv11
        case .v1_2: return .TLSv12
        case .v1_3: return .TLSv13
        }
    }
}

// MARK: - Pinned Domain

/// A domain with SPKI certificate pin hashes for validation.
public struct PinnedDomain: Sendable, Equatable {

    /// The hostname to match (e.g., `"api.paymedia.lk"`).
    public let hostname: String

    /// SHA-256 hashes of Subject Public Key Info (SPKI) in Base64 encoding.
    ///
    /// At least one primary pin and one backup pin are recommended.
    public let spkiHashes: [String]

    /// Whether the pins apply to subdomains as well.
    public let includeSubdomains: Bool

    /// Creates a pinned domain configuration.
    ///
    /// - Parameters:
    ///   - hostname: The hostname to pin.
    ///   - spkiHashes: Base64-encoded SPKI SHA-256 hashes.
    ///   - includeSubdomains: Apply to subdomains. Defaults to `false`.
    public init(
        hostname: String,
        spkiHashes: [String],
        includeSubdomains: Bool = false
    ) {
        self.hostname = hostname
        self.spkiHashes = spkiHashes
        self.includeSubdomains = includeSubdomains
    }
}
