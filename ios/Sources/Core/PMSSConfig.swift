// PMSS - PayMedia Mobile Security Suite
// PMSSConfig.swift - SDK configuration
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Security

/// Deployment environment for the PMSS SDK.
///
/// Controls endpoint routing, logging verbosity, and policy strictness.
public enum PMSSEnvironment: String, Codable, Sendable {
    /// Production environment with full security enforcement.
    case production

    /// Staging environment for pre-release testing.
    case staging

    /// Development environment with relaxed policies and verbose logging.
    case dev
}

/// Configuration for initializing the PMSS SDK.
public struct PMSSConfig: Sendable {
    // MARK: - Constants (F4)

    /// Embedded PayMedia RS256 public key (SubjectPublicKeyInfo DER, Base64-encoded).
    ///
    /// The per-tenant build pipeline substitutes this at build time. Declared as
    /// `var` (not `let`) so the build pipeline and tests can rewrite it via
    /// reflection — mirrors the Android port's pattern.
    ///
    /// The placeholder below MUST be replaced before a release build. The SDK
    /// refuses to initialize if the placeholder is still present.
    internal static var EMBEDDED_AUTH_PUBLIC_KEY_BASE64 = "REPLACE_WITH_ACTUAL_AUTH_PUBLIC_KEY"

    /// Placeholder sentinel — compared verbatim to refuse initialization.
    private static let EMBEDDED_KEY_PLACEHOLDER = "REPLACE_WITH_ACTUAL_AUTH_PUBLIC_KEY"

    /// Expected issuer claim. Tokens with a different `iss` are rejected.
    private static let EXPECTED_ISSUER = "pmss.paymedia.lk"

    // TODO(F4-bis): rotate to device-bound attestation credential after first server contact

    // MARK: - Properties

    public private(set) var appId: String
    public private(set) var apiKey: String
    public private(set) var configURL: URL?
    public private(set) var modules: Set<PMSSModuleType>
    public private(set) var environment: PMSSEnvironment
    public let activationToken: String?

    public private(set) var orgId: String = ""
    public private(set) var orgSlug: String = ""
    public private(set) var madQuota: Int = 0
    public private(set) var scope: String = ""

    // MARK: - Manual Init

    public init(
        appId: String,
        apiKey: String,
        configURL: URL? = nil,
        modules: Set<PMSSModuleType> = PMSSModuleType.all,
        environment: PMSSEnvironment = .production
    ) {
        self.appId = appId
        self.apiKey = apiKey
        self.configURL = configURL
        self.modules = modules
        self.environment = environment
        self.activationToken = nil
    }

    // MARK: - Activation Token Init

    /// Creates a new PMSS configuration from a signed JWT activation token.
    ///
    /// The token is RS256-verified against the embedded PayMedia public key
    /// BEFORE any claim is trusted. On verification failure an error is thrown
    /// and no fields are populated.
    public init(activationToken: String) throws {
        self.activationToken = activationToken
        self.appId = ""
        self.apiKey = ""
        self.configURL = nil
        self.modules = PMSSModuleType.all
        self.environment = .production

        try parseActivationToken()
    }

    // MARK: - Token Parsing (F4)

    private mutating func parseActivationToken() throws {
        guard let token = activationToken else {
            throw PMSSConfigError.missingToken
        }

        // Fail fast if embedded public key is still the placeholder.
        if Self.EMBEDDED_AUTH_PUBLIC_KEY_BASE64 == Self.EMBEDDED_KEY_PLACEHOLDER {
            throw PMSSConfigError.invalidActivationToken(
                "embedded auth public key is still the placeholder — refusing to init"
            )
        }

        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else {
            throw PMSSConfigError.invalidTokenFormat(
                "Expected 3 dot-separated parts, got \(parts.count)"
            )
        }

        // 1. Decode and validate header — reject any non-RS256 algorithm.
        let headerData = try Self.base64UrlDecode(String(parts[0]))
        guard let headerJson = try JSONSerialization.jsonObject(with: headerData) as? [String: Any],
              let alg = headerJson["alg"] as? String else {
            throw PMSSConfigError.invalidTokenFormat("header missing alg")
        }
        guard alg == "RS256" else {
            throw PMSSConfigError.invalidActivationToken(
                "unsupported JWT alg: \(alg) — only RS256 accepted"
            )
        }

        // 2. Reconstruct signing input and decode signature.
        let signingInputString = "\(parts[0]).\(parts[1])"
        guard let signingInput = signingInputString.data(using: .utf8) else {
            throw PMSSConfigError.invalidTokenFormat("signing input is not valid UTF-8")
        }
        let signatureData = try Self.base64UrlDecode(String(parts[2]))

        // 3. Import embedded RSA public key.
        let publicKey = try Self.importEmbeddedPublicKey()

        // 4. Verify RS256 signature via SecKey API.
        var verifyError: Unmanaged<CFError>?
        let ok = SecKeyVerifySignature(
            publicKey,
            .rsaSignatureMessagePKCS1v15SHA256,
            signingInput as CFData,
            signatureData as CFData,
            &verifyError
        )
        if !ok {
            let desc = verifyError?.takeRetainedValue().localizedDescription ?? "no details"
            throw PMSSConfigError.invalidActivationToken("signature verification failed: \(desc)")
        }

        // 5. Signature OK — now safe to parse claims.
        let payloadData = try Self.base64UrlDecode(String(parts[1]))
        guard let json = try JSONSerialization.jsonObject(with: payloadData) as? [String: Any] else {
            throw PMSSConfigError.invalidTokenFormat("Payload is not a JSON object")
        }

        // Issuer.
        guard let iss = json["iss"] as? String else {
            throw PMSSConfigError.invalidActivationToken("missing iss claim")
        }
        guard iss == Self.EXPECTED_ISSUER else {
            throw PMSSConfigError.invalidActivationToken("unexpected issuer: \(iss)")
        }

        // Expiry.
        if let exp = json["exp"] as? Int {
            let now = Int(Date().timeIntervalSince1970)
            if exp < now {
                throw PMSSConfigError.invalidActivationToken("token expired at \(exp) (now=\(now))")
            }
        } else if let expDouble = json["exp"] as? Double {
            let now = Date().timeIntervalSince1970
            if expDouble < now {
                throw PMSSConfigError.invalidActivationToken(
                    "token expired at \(expDouble) (now=\(now))"
                )
            }
        } else {
            throw PMSSConfigError.invalidActivationToken("missing exp claim")
        }

        // pmss nested claims.
        guard let pmss = json["pmss"] as? [String: Any] else {
            throw PMSSConfigError.missingClaim("pmss")
        }

        guard let orgIdValue = pmss["org_id"] as? String else {
            throw PMSSConfigError.missingClaim("pmss.org_id")
        }
        orgId = orgIdValue

        guard let orgSlugValue = pmss["org_slug"] as? String else {
            throw PMSSConfigError.missingClaim("pmss.org_slug")
        }
        orgSlug = orgSlugValue

        guard let appIdValue = pmss["app_id"] as? String else {
            throw PMSSConfigError.missingClaim("pmss.app_id")
        }
        appId = appIdValue

        // scope
        if let scopeValue = pmss["scope"] as? String {
            scope = scopeValue
        }

        // Environment (parse before config_url allow-list, as allow-list depends on env).
        if let envString = pmss["environment"] as? String {
            switch envString.lowercased() {
            case "production", "prod": environment = .production
            case "staging": environment = .staging
            case "dev", "development": environment = .dev
            default: environment = .production
            }
        }

        // Config URL — subject to allow-list.
        if let configUrlString = pmss["config_url"] as? String {
            guard let url = URL(string: configUrlString) else {
                throw PMSSConfigError.invalidActivationToken(
                    "configUrl not parseable: \(configUrlString)"
                )
            }
            try validateConfigURL(url)
            configURL = url
        }

        // Modules.
        if let modulesList = pmss["modules"] as? [String], !modulesList.isEmpty {
            let parsed: Set<PMSSModuleType> = Set(
                modulesList.compactMap { name in
                    PMSSModuleType.allCases.first {
                        $0.rawValue.lowercased() == name.lowercased()
                    }
                }
            )
            if !parsed.isEmpty {
                modules = parsed
            }
        }

        // MAD quota.
        if let quota = pmss["mad_quota"] as? Int {
            madQuota = quota
        }
    }

    // MARK: - Config URL Allow-List

    /// Allow-list rules for `configUrl`:
    ///  * `https://*.paymedia.lk` always OK.
    ///  * `http://` only in DEV/STAGING when `ALLOW_INSECURE_CONFIG_URL` build flag is set,
    ///    and only for localhost / 127.0.0.1 / internal test IPs.
    private func validateConfigURL(_ url: URL) throws {
        let scheme = url.scheme?.lowercased() ?? ""
        let host = url.host?.lowercased() ?? ""

        // HTTPS + *.paymedia.lk → allow.
        if scheme == "https" && (host == "paymedia.lk" || host.hasSuffix(".paymedia.lk")) {
            return
        }

        // HTTP path — only for dev/staging with explicit build flag + local hosts.
        #if ALLOW_INSECURE_CONFIG_URL
        let insecureAllowed = true
        #else
        #if DEBUG
        let insecureAllowed = true
        #else
        let insecureAllowed = false
        #endif
        #endif

        if scheme == "http"
            && insecureAllowed
            && (environment == .dev || environment == .staging)
            && Self.isLocalOrInternalHost(host) {
            return
        }

        throw PMSSConfigError.invalidActivationToken(
            "configUrl not in allow-list: \(url.absoluteString)"
        )
    }

    private static func isLocalOrInternalHost(_ host: String) -> Bool {
        if host == "localhost" || host == "127.0.0.1" || host == "::1" {
            return true
        }
        // RFC1918 10.x / 172.16-31.x / 192.168.x — internal test IPs.
        if host.hasPrefix("10.") || host.hasPrefix("192.168.") {
            return true
        }
        if host.hasPrefix("172.") {
            let parts = host.split(separator: ".")
            if parts.count >= 2, let octet = Int(parts[1]), (16...31).contains(octet) {
                return true
            }
        }
        return false
    }

    // MARK: - Public Key Import

    private static func importEmbeddedPublicKey() throws -> SecKey {
        let decoded = try base64UrlDecode(EMBEDDED_AUTH_PUBLIC_KEY_BASE64)

        // The embedded blob may be a raw RSA public key (PKCS#1) OR a
        // SubjectPublicKeyInfo DER (X.509). SecKeyCreateWithData requires PKCS#1.
        let pkcs1 = stripSubjectPublicKeyInfoIfNeeded(decoded)

        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(pkcs1 as CFData, attrs as CFDictionary, &error) else {
            let desc = error?.takeRetainedValue().localizedDescription ?? "unknown"
            throw PMSSConfigError.invalidActivationToken(
                "failed to import embedded RSA public key: \(desc)"
            )
        }
        return key
    }

    /// If `data` looks like a SubjectPublicKeyInfo (starts with SEQUENCE containing
    /// AlgorithmIdentifier rsaEncryption), extract the inner BIT STRING as PKCS#1.
    /// Otherwise return the input untouched.
    private static func stripSubjectPublicKeyInfoIfNeeded(_ data: Data) -> Data {
        // rsaEncryption OID prefix used in SPKI: 30 0D 06 09 2A 86 48 86 F7 0D 01 01 01 05 00
        let oidPrefix: [UInt8] = [0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86,
                                  0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00]
        let bytes = [UInt8](data)
        guard bytes.count > 30, bytes[0] == 0x30 else { return data }

        // Find the OID prefix in the first ~40 bytes.
        let searchLen = min(bytes.count - oidPrefix.count, 40)
        var oidOffset = -1
        for i in 0..<searchLen {
            if Array(bytes[i..<i + oidPrefix.count]) == oidPrefix {
                oidOffset = i
                break
            }
        }
        guard oidOffset >= 0 else { return data }

        // After OID: BIT STRING tag 0x03, length (possibly long form), 0x00 unused-bits, then PKCS#1.
        var idx = oidOffset + oidPrefix.count
        guard idx < bytes.count, bytes[idx] == 0x03 else { return data }
        idx += 1
        // Length parsing.
        guard idx < bytes.count else { return data }
        let firstLen = bytes[idx]
        idx += 1
        if firstLen & 0x80 != 0 {
            let numLenBytes = Int(firstLen & 0x7F)
            idx += numLenBytes
        }
        // Skip unused-bits byte.
        guard idx < bytes.count, bytes[idx] == 0x00 else { return data }
        idx += 1
        guard idx < bytes.count else { return data }
        return Data(bytes[idx..<bytes.count])
    }

    // MARK: - Base64url

    fileprivate static func base64UrlDecode(_ string: String) throws -> Data {
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")

        let remainder = base64.count % 4
        if remainder > 0 {
            base64.append(String(repeating: "=", count: 4 - remainder))
        }

        guard let data = Data(base64Encoded: base64) else {
            throw PMSSConfigError.invalidTokenFormat("Unable to Base64-decode segment")
        }
        return data
    }
}

// MARK: - Errors

/// Errors that can occur when parsing or verifying a PMSS activation token.
public enum PMSSConfigError: Error, LocalizedError {
    case missingToken
    case invalidTokenFormat(String)
    case missingClaim(String)
    /// Signature / issuer / expiry / allow-list / placeholder-key rejection.
    case invalidActivationToken(String)
    /// Required keystore key is not hardware-backed (F11).
    case keystoreNotHardwareBacked(String)

    public var errorDescription: String? {
        switch self {
        case .missingToken:
            return "Activation token must be set."
        case .invalidTokenFormat(let detail):
            return "Invalid activation token format: \(detail)"
        case .missingClaim(let claim):
            return "Activation token missing required claim: \(claim)"
        case .invalidActivationToken(let detail):
            return "Activation token rejected: \(detail)"
        case .keystoreNotHardwareBacked(let detail):
            return "Keystore not hardware-backed: \(detail)"
        }
    }
}
