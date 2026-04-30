// PMSS - PayMedia Mobile Security Suite
// RiskLevel.swift - Session risk level classification
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation

/// Composite risk level derived from all active threat signals.
///
/// The risk level categorizes the current session's trust posture based on
/// a numeric score (0-100). Higher scores indicate greater trust.
///
/// | Level       | Score Range |
/// |-------------|-------------|
/// | `.trusted`  | 85 - 100    |
/// | `.moderate` | 65 - 84     |
/// | `.low`      | 40 - 64     |
/// | `.untrusted`| 0 - 39      |
///
/// Create from a numeric score:
/// ```swift
/// let level = RiskLevel(score: 72) // .moderate
/// ```
public enum RiskLevel: Sendable, Equatable {
    /// Trusted session with minimal risk (score 85-100).
    case trusted

    /// Moderate risk detected, enhanced monitoring recommended (score 65-84).
    case moderate

    /// Low trust level, sensitive operations should be restricted (score 40-64).
    case low

    /// Untrusted session, critical operations must be blocked (score 0-39).
    case untrusted

    // MARK: - Factory

    /// Creates a risk level from a numeric score.
    ///
    /// - Parameter score: An integer from 0 to 100, where 100 is fully trusted.
    ///   Values outside the 0-100 range are clamped.
    /// - Returns: The corresponding risk level.
    public init(score: Int) {
        let clamped = min(max(score, 0), 100)
        switch clamped {
        case 85...100:
            self = .trusted
        case 65...84:
            self = .moderate
        case 40...64:
            self = .low
        default:
            self = .untrusted
        }
    }

    // MARK: - Score Range

    /// The closed range of scores that map to this risk level.
    public var scoreRange: ClosedRange<Int> {
        switch self {
        case .trusted:   return 85...100
        case .moderate:  return 65...84
        case .low:       return 40...64
        case .untrusted: return 0...39
        }
    }
}

// MARK: - Codable

extension RiskLevel: Codable {
    private enum CodingKeys: String, CodingKey {
        case level
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let rawValue = try container.decode(String.self)
        switch rawValue {
        case "trusted":   self = .trusted
        case "moderate":  self = .moderate
        case "low":       self = .low
        case "untrusted": self = .untrusted
        default:
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unknown risk level: \(rawValue)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .trusted:   try container.encode("trusted")
        case .moderate:  try container.encode("moderate")
        case .low:       try container.encode("low")
        case .untrusted: try container.encode("untrusted")
        }
    }
}
