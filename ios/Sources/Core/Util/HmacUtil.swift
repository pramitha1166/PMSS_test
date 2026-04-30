// PMSS - PayMedia Mobile Security Suite
// HmacUtil.swift - HMAC-SHA256 utility
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import CryptoKit

/// Utility for computing HMAC-SHA256 signatures.
///
/// Used internally by ``EventReporter`` and ``ConfigManager`` for
/// signing threat events and validating configuration payloads.
///
/// ```swift
/// let signature = HmacUtil.sign(data: eventData, key: signingKey)
/// let isValid = HmacUtil.verify(data: payload, signature: sig, key: key)
/// ```
public enum HmacUtil: Sendable {

    /// Computes an HMAC-SHA256 signature for the given data.
    ///
    /// - Parameters:
    ///   - data: The data to sign.
    ///   - key: The symmetric key used for signing.
    /// - Returns: The HMAC signature as a lowercase hex-encoded string.
    public static func sign(data: Data, key: SymmetricKey) -> String {
        let hmac = HMAC<SHA256>.authenticationCode(for: data, using: key)
        return hmac.map { String(format: "%02x", $0) }.joined()
    }

    /// Computes an HMAC-SHA256 signature using raw key bytes.
    ///
    /// - Parameters:
    ///   - data: The data to sign.
    ///   - keyData: The raw key bytes.
    /// - Returns: The HMAC signature as a lowercase hex-encoded string.
    public static func sign(data: Data, keyData: Data) -> String {
        let key = SymmetricKey(data: keyData)
        return sign(data: data, key: key)
    }

    /// Verifies an HMAC-SHA256 signature against the expected value.
    ///
    /// Uses constant-time comparison to prevent timing attacks.
    ///
    /// - Parameters:
    ///   - data: The original data.
    ///   - signature: The hex-encoded HMAC signature to verify.
    ///   - key: The symmetric key used for verification.
    /// - Returns: `true` if the signature is valid, `false` otherwise.
    public static func verify(data: Data, signature: String, key: SymmetricKey) -> Bool {
        let expectedHmac = HMAC<SHA256>.authenticationCode(for: data, using: key)
        guard let signatureData = Data(hexString: signature) else {
            return false
        }
        return expectedHmac.elementsEqual(signatureData)
    }

    /// Verifies an HMAC-SHA256 signature using raw key bytes.
    ///
    /// - Parameters:
    ///   - data: The original data.
    ///   - signature: The hex-encoded HMAC signature to verify.
    ///   - keyData: The raw key bytes.
    /// - Returns: `true` if the signature is valid, `false` otherwise.
    public static func verify(data: Data, signature: String, keyData: Data) -> Bool {
        let key = SymmetricKey(data: keyData)
        return verify(data: data, signature: signature, key: key)
    }

    /// Computes a SHA-256 hash of the given data.
    ///
    /// - Parameter data: The data to hash.
    /// - Returns: The hash as a lowercase hex-encoded string.
    public static func sha256(_ data: Data) -> String {
        let hash = SHA256.hash(data: data)
        return hash.map { String(format: "%02x", $0) }.joined()
    }
}

// MARK: - Data Hex Conversion

extension Data {
    /// Creates `Data` from a hex-encoded string.
    ///
    /// - Parameter hexString: A string of hex characters (e.g., `"48656c6c6f"`).
    /// - Returns: The decoded data, or `nil` if the string is invalid hex.
    init?(hexString: String) {
        let len = hexString.count
        guard len % 2 == 0 else { return nil }

        var data = Data(capacity: len / 2)
        var index = hexString.startIndex

        for _ in 0..<(len / 2) {
            let nextIndex = hexString.index(index, offsetBy: 2)
            guard let byte = UInt8(hexString[index..<nextIndex], radix: 16) else {
                return nil
            }
            data.append(byte)
            index = nextIndex
        }

        self = data
    }

    /// Returns a lowercase hex-encoded string representation of this data.
    public var hexEncodedString: String {
        map { String(format: "%02x", $0) }.joined()
    }
}
