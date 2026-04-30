// PMSS - PayMedia Mobile Security Suite
// CertificatePinManager.swift - Certificate pinning with SPKI hash validation
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Security
import CryptoKit
import Core

/// Manages TLS certificate pinning using SPKI (Subject Public Key Info) hash comparison.
///
/// `CertificatePinManager` implements `URLSessionDelegate` to intercept server
/// authentication challenges and validate certificate chains against pre-configured
/// SPKI SHA-256 hashes. This prevents man-in-the-middle attacks even when a
/// rogue CA certificate is installed on the device.
///
/// ## Pin Format
///
/// Pins are Base64-encoded SHA-256 hashes of the DER-encoded Subject Public Key
/// Info (SPKI) structure from the server's leaf certificate or an intermediate CA.
///
/// ## Backup Pins
///
/// Each domain should have at least two pins: a primary (current certificate) and
/// a backup (for certificate rotation). Pin rotation is supported via configuration
/// updates from the PMSS Config Service.
///
/// ## Thread Safety
///
/// `CertificatePinManager` is thread-safe. Pin configuration updates are synchronized
/// with an internal lock.
public final class CertificatePinManager: NSObject, @unchecked Sendable {

    // MARK: - Singleton

    /// Shared certificate pin manager instance.
    public static let shared = CertificatePinManager()

    // MARK: - Types

    /// Result of a certificate pin validation.
    public struct PinValidationResult: Sendable {
        /// Whether the certificate matched a configured pin.
        public let isPinned: Bool

        /// The hostname that was validated.
        public let hostname: String

        /// The SPKI hash of the server certificate, if computed.
        public let serverSPKIHash: String?

        /// The matching pin hash, if the certificate was pinned.
        public let matchedPin: String?

        /// An error message if validation failed.
        public let error: String?
    }

    // MARK: - Properties

    /// Configured pinned domains, protected by a lock.
    private var pinnedDomains: [PinnedDomain] = []

    /// Internal lock for thread-safe access to pin configuration.
    private let lock = NSLock()

    /// Logger module name.
    private static let logModule = "CryptoShield.CertPinManager"

    /// Callback invoked when a pin validation fails.
    public var onPinFailure: ((PinValidationResult) -> Void)?

    // MARK: - Initialization

    private override init() {
        super.init()
    }

    /// Initializer for testing with pre-configured pins.
    init(pinnedDomains: [PinnedDomain]) {
        self.pinnedDomains = pinnedDomains
        super.init()
    }

    // MARK: - Configuration

    /// Updates the pinned domain configuration.
    ///
    /// Call this during module initialization or when receiving updated
    /// pins from the PMSS Config Service.
    ///
    /// - Parameter domains: The updated list of pinned domains.
    public func configure(pinnedDomains: [PinnedDomain]) {
        lock.withLock {
            self.pinnedDomains = pinnedDomains
        }

        PMSSLogger.shared.debug(
            "Certificate pins updated: \(pinnedDomains.count) domain(s)",
            module: Self.logModule
        )
    }

    /// Adds a single pinned domain to the configuration.
    ///
    /// - Parameter domain: The pinned domain to add.
    public func addPinnedDomain(_ domain: PinnedDomain) {
        lock.withLock {
            // Replace if hostname already exists
            pinnedDomains.removeAll { $0.hostname == domain.hostname }
            pinnedDomains.append(domain)
        }

        PMSSLogger.shared.debug(
            "Added certificate pin for: \(domain.hostname)",
            module: Self.logModule
        )
    }

    /// Removes pins for a specific hostname.
    ///
    /// - Parameter hostname: The hostname to unpin.
    public func removePinnedDomain(hostname: String) {
        lock.withLock {
            pinnedDomains.removeAll { $0.hostname == hostname }
        }

        PMSSLogger.shared.debug(
            "Removed certificate pin for: \(hostname)",
            module: Self.logModule
        )
    }

    // MARK: - Validation

    /// Validates a server trust object against configured pins.
    ///
    /// Extracts the SPKI hash from each certificate in the trust chain
    /// and compares it against the configured hashes for the hostname.
    ///
    /// - Parameters:
    ///   - serverTrust: The server's trust object from the authentication challenge.
    ///   - hostname: The hostname being connected to.
    /// - Returns: A ``PinValidationResult`` indicating whether the pin matched.
    public func validate(serverTrust: SecTrust, hostname: String) -> PinValidationResult {
        let domains = lock.withLock { self.pinnedDomains }

        // Find the matching pinned domain configuration
        guard let pinnedDomain = findPinnedDomain(for: hostname, in: domains) else {
            // No pins configured for this domain; allow the connection
            PMSSLogger.shared.debug(
                "No certificate pins configured for: \(hostname)",
                module: Self.logModule
            )
            return PinValidationResult(
                isPinned: true,
                hostname: hostname,
                serverSPKIHash: nil,
                matchedPin: nil,
                error: nil
            )
        }

        // Standard SSL evaluation first
        let policy = SecPolicyCreateSSL(true, hostname as CFString)
        SecTrustSetPolicies(serverTrust, policy)

        var secResult: SecTrustResultType = .invalid
        SecTrustEvaluate(serverTrust, &secResult)

        guard secResult == .unspecified || secResult == .proceed else {
            PMSSLogger.shared.warning(
                "Standard SSL evaluation failed for \(hostname): result=\(secResult.rawValue)",
                module: Self.logModule
            )
            return PinValidationResult(
                isPinned: false,
                hostname: hostname,
                serverSPKIHash: nil,
                matchedPin: nil,
                error: "SSL evaluation failed with result: \(secResult.rawValue)"
            )
        }

        // Extract certificates and check SPKI hashes
        let certificateCount = SecTrustGetCertificateCount(serverTrust)
        var serverHash: String?

        for index in 0..<certificateCount {
            guard let certificate = SecTrustGetCertificateAtIndex(serverTrust, index) else {
                continue
            }

            guard let spkiHash = extractSPKIHash(from: certificate) else {
                continue
            }

            if index == 0 {
                serverHash = spkiHash
            }

            // Check if this hash matches any configured pin
            if pinnedDomain.spkiHashes.contains(spkiHash) {
                PMSSLogger.shared.debug(
                    "Certificate pin matched for \(hostname) at chain index \(index)",
                    module: Self.logModule
                )
                return PinValidationResult(
                    isPinned: true,
                    hostname: hostname,
                    serverSPKIHash: spkiHash,
                    matchedPin: spkiHash,
                    error: nil
                )
            }
        }

        // No pin matched
        PMSSLogger.shared.warning(
            "Certificate pin validation FAILED for \(hostname). Server hash: \(serverHash ?? "unknown")",
            module: Self.logModule
        )

        let result = PinValidationResult(
            isPinned: false,
            hostname: hostname,
            serverSPKIHash: serverHash,
            matchedPin: nil,
            error: "No SPKI hash matched configured pins for \(hostname)"
        )

        onPinFailure?(result)

        return result
    }

    // MARK: - SPKI Hash Extraction

    /// Extracts the SPKI SHA-256 hash from a certificate.
    ///
    /// - Parameter certificate: The `SecCertificate` to extract from.
    /// - Returns: The Base64-encoded SHA-256 hash of the SPKI, or `nil` on failure.
    public func extractSPKIHash(from certificate: SecCertificate) -> String? {
        guard let publicKey = SecCertificateCopyKey(certificate) else {
            return nil
        }

        guard let publicKeyData = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else {
            return nil
        }

        // Build the SPKI structure by prepending the appropriate ASN.1 header
        // For RSA and EC keys, we need different headers
        let spkiData: Data

        if let keyType = SecKeyCopyAttributes(publicKey) as? [String: Any],
           let type = keyType[kSecAttrKeyType as String] as? String {
            if type == (kSecAttrKeyTypeECSECPrimeRandom as String) {
                // EC key - prepend EC SPKI header
                spkiData = buildECSPKI(publicKeyData: publicKeyData)
            } else {
                // RSA key - prepend RSA SPKI header
                spkiData = buildRSASPKI(publicKeyData: publicKeyData)
            }
        } else {
            // Unknown key type, hash the raw public key data
            spkiData = publicKeyData
        }

        // Compute SHA-256 hash
        let hash = SHA256.hash(data: spkiData)
        return Data(hash).base64EncodedString()
    }

    // MARK: - Private Helpers

    /// Finds the pinned domain configuration matching a hostname.
    private func findPinnedDomain(for hostname: String, in domains: [PinnedDomain]) -> PinnedDomain? {
        // Exact match first
        if let exact = domains.first(where: { $0.hostname == hostname }) {
            return exact
        }

        // Subdomain match
        for domain in domains where domain.includeSubdomains {
            if hostname.hasSuffix(".\(domain.hostname)") {
                return domain
            }
        }

        return nil
    }

    /// ASN.1 header for EC P-256 SPKI.
    private static let ecP256SPKIHeader: [UInt8] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86,
        0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
        0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03,
        0x42, 0x00
    ]

    /// ASN.1 header for RSA 2048 SPKI.
    private static let rsa2048SPKIHeader: [UInt8] = [
        0x30, 0x82, 0x01, 0x22, 0x30, 0x0D, 0x06, 0x09,
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01,
        0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0F, 0x00
    ]

    /// ASN.1 header for RSA 4096 SPKI.
    private static let rsa4096SPKIHeader: [UInt8] = [
        0x30, 0x82, 0x02, 0x22, 0x30, 0x0D, 0x06, 0x09,
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01,
        0x01, 0x05, 0x00, 0x03, 0x82, 0x02, 0x0F, 0x00
    ]

    /// Builds an EC SPKI structure from raw public key data.
    private func buildECSPKI(publicKeyData: Data) -> Data {
        var spki = Data(Self.ecP256SPKIHeader)
        spki.append(publicKeyData)
        return spki
    }

    /// Builds an RSA SPKI structure from raw public key data.
    private func buildRSASPKI(publicKeyData: Data) -> Data {
        let header: [UInt8]
        if publicKeyData.count <= 270 {
            header = Self.rsa2048SPKIHeader
        } else {
            header = Self.rsa4096SPKIHeader
        }
        var spki = Data(header)
        spki.append(publicKeyData)
        return spki
    }
}

// MARK: - URLSessionDelegate

extension CertificatePinManager: URLSessionDelegate {

    /// Handles authentication challenges for certificate pinning.
    ///
    /// This method intercepts `URLAuthenticationMethodServerTrust` challenges
    /// and validates the server certificate against configured SPKI pins.
    public func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let serverTrust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        let hostname = challenge.protectionSpace.host
        let result = validate(serverTrust: serverTrust, hostname: hostname)

        if result.isPinned {
            let credential = URLCredential(trust: serverTrust)
            completionHandler(.useCredential, credential)
        } else {
            PMSSLogger.shared.warning(
                "Rejecting connection to \(hostname): certificate pin mismatch",
                module: "CryptoShield.CertPinManager"
            )
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

// MARK: - URLSessionTaskDelegate

extension CertificatePinManager: URLSessionTaskDelegate {

    /// Handles per-task authentication challenges for certificate pinning.
    public func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let serverTrust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        let hostname = challenge.protectionSpace.host
        let result = validate(serverTrust: serverTrust, hostname: hostname)

        if result.isPinned {
            let credential = URLCredential(trust: serverTrust)
            completionHandler(.useCredential, credential)
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

// MARK: - Pinned URLSession Factory

extension CertificatePinManager {

    /// Creates a `URLSession` configured with certificate pinning.
    ///
    /// Network requests made through this session will have their server
    /// certificates validated against the configured SPKI pins.
    ///
    /// - Parameter configuration: The URL session configuration. Defaults to `.default`.
    /// - Returns: A `URLSession` with pinning enabled.
    public func createPinnedSession(
        configuration: URLSessionConfiguration = .default
    ) -> URLSession {
        configuration.tlsMinimumSupportedProtocolVersion = .TLSv12
        return URLSession(
            configuration: configuration,
            delegate: self,
            delegateQueue: nil
        )
    }
}
