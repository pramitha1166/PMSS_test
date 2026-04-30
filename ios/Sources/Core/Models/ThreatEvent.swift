// PMSS - PayMedia Mobile Security Suite
// ThreatEvent.swift - Canonical threat event model
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
#if canImport(UIKit)
import UIKit
#endif

/// A canonical threat event matching the PMSS telemetry schema (v2).
///
/// Each `ThreatEvent` represents a single security observation produced by a
/// shield module. Events are serialized to JSON for telemetry reporting and
/// signed with HMAC-SHA256 for integrity verification.
///
/// The schema is shared across iOS and Android to ensure consistent backend processing.
///
/// ```swift
/// let event = ThreatEvent(
///     appId: "com.example.app",
///     deviceHash: "abc123...",
///     sessionHash: "def456...",
///     module: .appShield,
///     threatClass: .fridaDetected,
///     severity: .critical,
///     actionTaken: .kill,
///     riskScore: 5
/// )
/// ```
public struct ThreatEvent: Codable, Sendable, Identifiable {

    // MARK: - Properties

    /// Unique identifier for this event.
    public let id: UUID

    /// Alias for ``id`` to satisfy the `Identifiable` protocol.
    public var eventId: UUID { id }

    /// Timestamp when the event was detected.
    public let timestamp: Date

    /// Schema version. Currently `2`.
    public let schemaVersion: Int

    /// Application identifier from the SDK configuration.
    public let appId: String

    /// SHA-256 hash identifying the device.
    public let deviceHash: String

    /// SHA-256 hash identifying the current session.
    public let sessionHash: String

    /// The module that produced this event.
    public let module: PMSSModuleType

    /// The classification of the detected threat.
    public let threatClass: ThreatClass

    /// The severity of the detected threat.
    public let severity: Severity

    /// The action taken in response to this threat.
    public let actionTaken: PMSSAction

    /// Operating system platform. Always `"ios"` on iOS.
    public let osPlatform: String

    /// Operating system version string (e.g., `"17.4.1"`).
    public let osVersion: String

    /// PMSS SDK version string.
    public let sdkVersion: String

    /// Bundle identifier of the offending application, if applicable.
    public let offenderPkg: String?

    /// Composite risk score from 0 (most dangerous) to 100 (fully trusted).
    public let riskScore: Int

    /// HMAC-SHA256 signature for event integrity verification.
    /// Set by ``EventReporter`` before transmission. `nil` until signed.
    public var hmacSha256: String?

    // MARK: - Constants

    /// Current PMSS SDK version.
    public static let currentSDKVersion = "1.0.0"

    // MARK: - Initialization

    /// Creates a new threat event.
    ///
    /// - Parameters:
    ///   - eventId: Unique event identifier. Defaults to a new UUID.
    ///   - timestamp: Detection timestamp. Defaults to now.
    ///   - appId: Application identifier.
    ///   - deviceHash: Device fingerprint hash.
    ///   - sessionHash: Session identifier hash.
    ///   - module: The producing module.
    ///   - threatClass: Threat classification.
    ///   - severity: Threat severity.
    ///   - actionTaken: Response action.
    ///   - offenderPkg: Offending package identifier, if known.
    ///   - riskScore: Risk score (0-100).
    public init(
        eventId: UUID = UUID(),
        timestamp: Date = Date(),
        appId: String,
        deviceHash: String,
        sessionHash: String,
        module: PMSSModuleType,
        threatClass: ThreatClass,
        severity: Severity,
        actionTaken: PMSSAction,
        offenderPkg: String? = nil,
        riskScore: Int
    ) {
        self.id = eventId
        self.timestamp = timestamp
        self.schemaVersion = 2
        self.appId = appId
        self.deviceHash = deviceHash
        self.sessionHash = sessionHash
        self.module = module
        self.threatClass = threatClass
        self.severity = severity
        self.actionTaken = actionTaken
        self.osPlatform = "ios"
        self.sdkVersion = Self.currentSDKVersion
        self.offenderPkg = offenderPkg
        self.riskScore = min(max(riskScore, 0), 100)
        self.hmacSha256 = nil

        #if canImport(UIKit)
        self.osVersion = UIDevice.current.systemVersion
        #else
        self.osVersion = ProcessInfo.processInfo.operatingSystemVersionString
        #endif
    }

    // MARK: - Codable

    private enum CodingKeys: String, CodingKey {
        case id = "eventId"
        case timestamp
        case schemaVersion
        case appId
        case deviceHash
        case sessionHash
        case module
        case threatClass
        case severity
        case actionTaken
        case osPlatform
        case osVersion
        case sdkVersion
        case offenderPkg
        case riskScore
        case hmacSha256
    }
}

// MARK: - JSON Serialization Helpers

extension ThreatEvent {
    /// The shared JSON encoder configured for the PMSS telemetry schema.
    public static let jsonEncoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }()

    /// The shared JSON decoder configured for the PMSS telemetry schema.
    public static let jsonDecoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }()

    /// Serializes this event to JSON `Data`.
    ///
    /// - Returns: UTF-8 encoded JSON data.
    /// - Throws: `EncodingError` if serialization fails.
    public func toJSONData() throws -> Data {
        try Self.jsonEncoder.encode(self)
    }

    /// Deserializes a threat event from JSON data.
    ///
    /// - Parameter data: UTF-8 encoded JSON data.
    /// - Returns: A decoded `ThreatEvent`.
    /// - Throws: `DecodingError` if deserialization fails.
    public static func from(jsonData data: Data) throws -> ThreatEvent {
        try Self.jsonDecoder.decode(ThreatEvent.self, from: data)
    }
}
