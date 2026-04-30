// PMSS - PayMedia Mobile Security Suite
// Severity.swift - Threat severity levels
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation

/// Severity classification for threat events.
///
/// Ordered from lowest to highest severity. Conforms to `Comparable`
/// so severity levels can be compared directly:
///
/// ```swift
/// if event.severity >= .high {
///     // Take immediate protective action
/// }
/// ```
public enum Severity: String, Codable, CaseIterable, Sendable, Comparable {
    /// Informational - no immediate threat but worth recording.
    case info

    /// Low severity - minor security concern.
    case low

    /// Medium severity - notable security concern requiring attention.
    case medium

    /// High severity - significant threat demanding immediate response.
    case high

    /// Critical severity - active exploitation or compromise detected.
    case critical

    // MARK: - Comparable

    /// Numeric rank for ordering. Lower values are less severe.
    private var rank: Int {
        switch self {
        case .info:     return 0
        case .low:      return 1
        case .medium:   return 2
        case .high:     return 3
        case .critical: return 4
        }
    }

    public static func < (lhs: Severity, rhs: Severity) -> Bool {
        lhs.rank < rhs.rank
    }
}
