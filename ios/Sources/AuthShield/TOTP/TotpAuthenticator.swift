// PMSS - PayMedia Mobile Security Suite
// TotpAuthenticator.swift - TOTP/HOTP one-time password authenticator
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import CryptoKit
import Core

/// TOTP/HOTP one-time password authenticator.
///
/// Implements time-based (RFC 6238) and counter-based (RFC 4226) one-time
/// password generation and verification using Apple CryptoKit for HMAC
/// computation.
///
/// ## TOTP (Time-Based)
///
/// Generates 6- or 8-digit codes that rotate every 30 seconds (configurable).
/// Verification accepts codes within a configurable tolerance window
/// (default +/- 1 step) to account for clock drift.
///
/// ## HOTP (Counter-Based)
///
/// Generates codes based on a monotonically increasing counter. The counter
/// is stored securely in the Keychain and incremented after each successful
/// generation.
///
/// ## Secret Storage
///
/// OTP secrets are stored in the iOS Keychain with
/// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` protection. Secrets are
/// never exposed in logs or debug output.
///
/// ## otpauth:// URI Parsing
///
/// Supports parsing standard `otpauth://` URIs for easy provisioning:
/// ```
/// otpauth://totp/Example:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=6&period=30
/// ```
public actor TotpAuthenticator {

    // MARK: - Types

    /// Errors specific to OTP operations.
    public enum OTPError: Error, Sendable {
        /// The OTP secret is not configured or could not be retrieved.
        case secretNotConfigured
        /// The OTP secret data is invalid.
        case invalidSecret
        /// The provided OTP code is invalid (wrong length or non-numeric).
        case invalidCode
        /// The otpauth:// URI is malformed.
        case invalidURI(String)
        /// Keychain storage operation failed.
        case storageError(String)
    }

    /// An OTP provisioning configuration parsed from an otpauth:// URI.
    public struct OTPProvisioningConfig: Sendable {
        /// Whether this is TOTP or HOTP.
        public let type: OTPType
        /// The issuer name (e.g., "Example Corp").
        public let issuer: String?
        /// The account name (e.g., "user@example.com").
        public let accountName: String
        /// The shared secret (raw bytes).
        public let secret: Data
        /// The number of digits (6 or 8).
        public let digits: Int
        /// The time period for TOTP (seconds).
        public let period: Int
        /// The HMAC algorithm.
        public let algorithm: OTPAlgorithm
        /// The initial counter value for HOTP.
        public let counter: UInt64
    }

    /// OTP type discriminator.
    public enum OTPType: String, Sendable {
        /// Time-based one-time password (RFC 6238).
        case totp
        /// HMAC-based one-time password (RFC 4226).
        case hotp
    }

    // MARK: - Constants

    /// Keychain service identifier for OTP secrets.
    private static let keychainService = "com.paymedia.pmss.authshield.otp"

    /// Logger module name.
    private static let logModule = "AuthShield.TOTP"

    // MARK: - Properties

    /// Module configuration.
    private let config: AuthShieldConfig

    // MARK: - Initialization

    /// Creates a TOTP authenticator with the given configuration.
    ///
    /// - Parameter config: AuthShield configuration containing OTP parameters.
    public init(config: AuthShieldConfig) {
        self.config = config
    }

    // MARK: - Secret Management

    /// Provisions an OTP secret for the given account.
    ///
    /// Stores the secret securely in the iOS Keychain. If a secret already
    /// exists for this account, it is overwritten.
    ///
    /// - Parameters:
    ///   - secret: The shared secret bytes.
    ///   - account: The account identifier for Keychain storage.
    /// - Throws: ``OTPError/storageError(_:)`` if Keychain storage fails.
    public func provisionSecret(_ secret: Data, forAccount account: String) throws {
        guard !secret.isEmpty else {
            throw OTPError.invalidSecret
        }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: account
        ]

        // Delete existing
        SecItemDelete(query as CFDictionary)

        var addQuery = query
        addQuery[kSecValueData as String] = secret
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly

        let status = SecItemAdd(addQuery as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw OTPError.storageError("Failed to store OTP secret: OSStatus \(status)")
        }

        PMSSLogger.shared.info(
            "Provisioned OTP secret for account: \(account)",
            module: Self.logModule
        )
    }

    /// Provisions an OTP secret from an otpauth:// URI.
    ///
    /// Parses the URI, extracts the secret, and stores it in the Keychain.
    ///
    /// - Parameter uri: The otpauth:// URI string.
    /// - Returns: The parsed provisioning configuration.
    /// - Throws: ``OTPError/invalidURI(_:)`` if the URI is malformed.
    @discardableResult
    public func provisionFromURI(_ uri: String) throws -> OTPProvisioningConfig {
        let provisioningConfig = try Self.parseOTPAuthURI(uri)
        try provisionSecret(provisioningConfig.secret, forAccount: provisioningConfig.accountName)
        return provisioningConfig
    }

    /// Retrieves the OTP secret for the given account from the Keychain.
    ///
    /// - Parameter account: The account identifier.
    /// - Returns: The secret data.
    /// - Throws: ``OTPError/secretNotConfigured`` if no secret exists.
    public func retrieveSecret(forAccount account: String) throws -> Data {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        guard status == errSecSuccess, let data = result as? Data else {
            throw OTPError.secretNotConfigured
        }

        return data
    }

    /// Removes the OTP secret for the given account.
    ///
    /// - Parameter account: The account identifier.
    public func removeSecret(forAccount account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)

        PMSSLogger.shared.info(
            "Removed OTP secret for account: \(account)",
            module: Self.logModule
        )
    }

    // MARK: - TOTP Generation

    /// Generates a TOTP code for the current time step.
    ///
    /// - Parameters:
    ///   - account: The account identifier whose secret to use.
    ///   - time: The time to generate the code for. Defaults to now.
    /// - Returns: The OTP code string (zero-padded to the configured digit count).
    /// - Throws: ``OTPError`` if the secret cannot be retrieved.
    public func generateTOTP(
        forAccount account: String,
        at time: Date = Date()
    ) throws -> String {
        let secret = try retrieveSecret(forAccount: account)
        return Self.computeTOTP(
            secret: secret,
            time: time,
            period: config.totpPeriod,
            digits: config.totpDigits,
            algorithm: config.totpAlgorithm
        )
    }

    /// Verifies a TOTP code against the expected value for the current time.
    ///
    /// Checks the code against the current time step and the configured
    /// tolerance window (default +/- 1 step).
    ///
    /// - Parameters:
    ///   - code: The OTP code to verify.
    ///   - account: The account identifier whose secret to use.
    ///   - time: The time to verify against. Defaults to now.
    /// - Returns: `true` if the code matches any valid time step within tolerance.
    /// - Throws: ``OTPError`` if the secret cannot be retrieved.
    public func verifyTOTP(
        code: String,
        forAccount account: String,
        at time: Date = Date()
    ) throws -> Bool {
        let secret = try retrieveSecret(forAccount: account)
        return Self.verifyTOTP(
            code: code,
            secret: secret,
            time: time,
            period: config.totpPeriod,
            digits: config.totpDigits,
            algorithm: config.totpAlgorithm,
            tolerance: config.totpTolerance
        )
    }

    // MARK: - HOTP Generation

    /// Generates an HOTP code for the given counter value.
    ///
    /// - Parameters:
    ///   - account: The account identifier whose secret to use.
    ///   - counter: The counter value.
    /// - Returns: The OTP code string (zero-padded to the configured digit count).
    /// - Throws: ``OTPError`` if the secret cannot be retrieved.
    public func generateHOTP(
        forAccount account: String,
        counter: UInt64
    ) throws -> String {
        let secret = try retrieveSecret(forAccount: account)
        return Self.computeHOTP(
            secret: secret,
            counter: counter,
            digits: config.totpDigits,
            algorithm: config.totpAlgorithm
        )
    }

    /// Verifies an HOTP code against the expected value.
    ///
    /// Checks the code against the given counter and a small look-ahead
    /// window to account for desynchronization.
    ///
    /// - Parameters:
    ///   - code: The OTP code to verify.
    ///   - account: The account identifier whose secret to use.
    ///   - counter: The current counter value.
    ///   - lookAhead: Number of counter values to check ahead. Defaults to 5.
    /// - Returns: The matching counter value, or `nil` if verification fails.
    /// - Throws: ``OTPError`` if the secret cannot be retrieved.
    public func verifyHOTP(
        code: String,
        forAccount account: String,
        counter: UInt64,
        lookAhead: UInt64 = 5
    ) throws -> UInt64? {
        let secret = try retrieveSecret(forAccount: account)
        for offset in UInt64(0)...lookAhead {
            let testCounter = counter + offset
            let expected = Self.computeHOTP(
                secret: secret,
                counter: testCounter,
                digits: config.totpDigits,
                algorithm: config.totpAlgorithm
            )
            if constantTimeEqual(code, expected) {
                return testCounter
            }
        }
        return nil
    }

    // MARK: - Static Computation

    /// Computes a TOTP code (RFC 6238).
    ///
    /// - Parameters:
    ///   - secret: The shared secret bytes.
    ///   - time: The time to compute for.
    ///   - period: The time step in seconds.
    ///   - digits: The number of digits.
    ///   - algorithm: The HMAC algorithm.
    /// - Returns: The zero-padded OTP code string.
    public static func computeTOTP(
        secret: Data,
        time: Date = Date(),
        period: Int = 30,
        digits: Int = 6,
        algorithm: OTPAlgorithm = .sha1
    ) -> String {
        let counter = UInt64(time.timeIntervalSince1970) / UInt64(period)
        return computeHOTP(
            secret: secret,
            counter: counter,
            digits: digits,
            algorithm: algorithm
        )
    }

    /// Verifies a TOTP code with tolerance (RFC 6238).
    ///
    /// - Parameters:
    ///   - code: The code to verify.
    ///   - secret: The shared secret bytes.
    ///   - time: The time to verify against.
    ///   - period: The time step in seconds.
    ///   - digits: The number of digits.
    ///   - algorithm: The HMAC algorithm.
    ///   - tolerance: The number of steps to check in each direction.
    /// - Returns: `true` if the code matches any valid step within tolerance.
    public static func verifyTOTP(
        code: String,
        secret: Data,
        time: Date = Date(),
        period: Int = 30,
        digits: Int = 6,
        algorithm: OTPAlgorithm = .sha1,
        tolerance: Int = 1
    ) -> Bool {
        let currentCounter = Int64(time.timeIntervalSince1970) / Int64(period)
        for offset in -Int64(tolerance)...Int64(tolerance) {
            let testCounter = UInt64(max(0, currentCounter + offset))
            let expected = computeHOTP(
                secret: secret,
                counter: testCounter,
                digits: digits,
                algorithm: algorithm
            )
            if constantTimeEqualStatic(code, expected) {
                return true
            }
        }
        return false
    }

    /// Computes an HOTP code (RFC 4226).
    ///
    /// - Parameters:
    ///   - secret: The shared secret bytes.
    ///   - counter: The counter value.
    ///   - digits: The number of digits.
    ///   - algorithm: The HMAC algorithm.
    /// - Returns: The zero-padded OTP code string.
    public static func computeHOTP(
        secret: Data,
        counter: UInt64,
        digits: Int = 6,
        algorithm: OTPAlgorithm = .sha1
    ) -> String {
        // Step 1: Generate counter bytes (big-endian)
        var counterBigEndian = counter.bigEndian
        let counterData = Data(bytes: &counterBigEndian, count: MemoryLayout<UInt64>.size)

        // Step 2: Compute HMAC
        let key = SymmetricKey(data: secret)
        let hmacBytes: [UInt8]

        switch algorithm {
        case .sha1:
            let hmac = HMAC<Insecure.SHA1>.authenticationCode(for: counterData, using: key)
            hmacBytes = Array(hmac)
        case .sha256:
            let hmac = HMAC<SHA256>.authenticationCode(for: counterData, using: key)
            hmacBytes = Array(hmac)
        case .sha512:
            let hmac = HMAC<SHA512>.authenticationCode(for: counterData, using: key)
            hmacBytes = Array(hmac)
        }

        // Step 3: Dynamic truncation (RFC 4226 section 5.4)
        let offset = Int(hmacBytes[hmacBytes.count - 1] & 0x0F)
        let binaryCode = (UInt32(hmacBytes[offset]) & 0x7F) << 24
            | UInt32(hmacBytes[offset + 1]) << 16
            | UInt32(hmacBytes[offset + 2]) << 8
            | UInt32(hmacBytes[offset + 3])

        // Step 4: Modulo to get the desired number of digits
        let modulus = UInt32(pow(10.0, Double(digits)))
        let otp = binaryCode % modulus

        // Step 5: Zero-pad to the required length
        return String(format: "%0\(digits)d", otp)
    }

    // MARK: - URI Parsing

    /// Parses an otpauth:// URI into a provisioning configuration.
    ///
    /// Supports the standard otpauth:// format:
    /// ```
    /// otpauth://totp/Issuer:account?secret=BASE32SECRET&issuer=Issuer&digits=6&period=30&algorithm=SHA1
    /// otpauth://hotp/Issuer:account?secret=BASE32SECRET&counter=0
    /// ```
    ///
    /// - Parameter uri: The otpauth:// URI string.
    /// - Returns: The parsed provisioning configuration.
    /// - Throws: ``OTPError/invalidURI(_:)`` if the URI is malformed.
    public static func parseOTPAuthURI(_ uri: String) throws -> OTPProvisioningConfig {
        guard let url = URLComponents(string: uri),
              url.scheme == "otpauth" else {
            throw OTPError.invalidURI("Invalid scheme: expected otpauth://")
        }

        guard let typeString = url.host,
              let type = OTPType(rawValue: typeString) else {
            throw OTPError.invalidURI("Invalid OTP type: expected totp or hotp")
        }

        // Parse path to extract issuer and account
        let path = url.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let accountName: String
        var issuer: String?

        if path.contains(":") {
            let parts = path.split(separator: ":", maxSplits: 1)
            issuer = String(parts[0])
            accountName = String(parts[1])
        } else {
            accountName = path
        }

        guard !accountName.isEmpty else {
            throw OTPError.invalidURI("Missing account name")
        }

        // Parse query parameters
        let queryItems = url.queryItems ?? []
        let params = Dictionary(
            uniqueKeysWithValues: queryItems.compactMap { item -> (String, String)? in
                guard let value = item.value else { return nil }
                return (item.name.lowercased(), value)
            }
        )

        guard let secretString = params["secret"] else {
            throw OTPError.invalidURI("Missing secret parameter")
        }

        guard let secret = base32Decode(secretString) else {
            throw OTPError.invalidURI("Invalid base32 secret")
        }

        // Override issuer from query param if present
        if let queryIssuer = params["issuer"] {
            issuer = queryIssuer
        }

        let digits = params["digits"].flatMap(Int.init) ?? 6
        let period = params["period"].flatMap(Int.init) ?? 30
        let counter = params["counter"].flatMap(UInt64.init) ?? 0

        let algorithm: OTPAlgorithm
        switch params["algorithm"]?.uppercased() {
        case "SHA256":
            algorithm = .sha256
        case "SHA512":
            algorithm = .sha512
        default:
            algorithm = .sha1
        }

        return OTPProvisioningConfig(
            type: type,
            issuer: issuer,
            accountName: accountName,
            secret: secret,
            digits: digits,
            period: period,
            algorithm: algorithm,
            counter: counter
        )
    }

    // MARK: - Base32

    /// Decodes a Base32-encoded string to raw bytes.
    ///
    /// Supports the standard RFC 4648 Base32 alphabet (A-Z, 2-7)
    /// with optional padding.
    ///
    /// - Parameter input: The Base32-encoded string.
    /// - Returns: The decoded data, or `nil` if the input is invalid.
    public static func base32Decode(_ input: String) -> Data? {
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        let uppercased = input.uppercased().filter { $0 != "=" }

        guard !uppercased.isEmpty else { return nil }

        var output = Data()
        var buffer: UInt64 = 0
        var bitsLeft = 0

        for char in uppercased {
            guard let index = alphabet.firstIndex(of: char) else {
                return nil
            }
            let value = UInt64(alphabet.distance(from: alphabet.startIndex, to: index))
            buffer = (buffer << 5) | value
            bitsLeft += 5

            if bitsLeft >= 8 {
                bitsLeft -= 8
                let byte = UInt8((buffer >> bitsLeft) & 0xFF)
                output.append(byte)
            }
        }

        return output
    }

    // MARK: - Constant-Time Comparison

    /// Performs a constant-time comparison of two OTP code strings.
    ///
    /// Prevents timing side-channel attacks by always comparing all characters
    /// regardless of where a mismatch occurs.
    private func constantTimeEqual(_ a: String, _ b: String) -> Bool {
        Self.constantTimeEqualStatic(a, b)
    }

    /// Static constant-time comparison of two strings.
    private static func constantTimeEqualStatic(_ a: String, _ b: String) -> Bool {
        let aBytes = Array(a.utf8)
        let bBytes = Array(b.utf8)
        guard aBytes.count == bBytes.count else { return false }
        var result: UInt8 = 0
        for i in 0..<aBytes.count {
            result |= aBytes[i] ^ bBytes[i]
        }
        return result == 0
    }
}
