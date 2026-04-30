// PMSS - PayMedia Mobile Security Suite
// ConfigManager.swift - Remote policy configuration manager
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Combine
import CryptoKit

/// Manages policy configuration loading, validation, caching, and refresh.
///
/// `ConfigManager` fetches the policy configuration from the PMSS Config Service,
/// validates its HMAC signature, caches it locally with encryption, and publishes
/// updates via Combine for reactive consumption.
///
/// ## Refresh Behavior
///
/// - **Periodic**: Automatically refreshes based on the interval in ``GlobalSettings/refreshIntervalSeconds``.
/// - **Force**: Call ``forceRefresh()`` to immediately fetch the latest configuration.
/// - **Fallback**: Uses the embedded default policy if the Config Service is unreachable.
///
/// ## Thread Safety
///
/// Implemented as an actor for safe concurrent access.
public actor ConfigManager {

    // MARK: - Singleton

    /// Shared configuration manager instance.
    public static let shared = ConfigManager()

    // MARK: - Properties

    /// Publisher that emits the latest policy configuration.
    /// Subscribe from any thread; values are published on the main queue.
    public nonisolated let configPublisher: AnyPublisher<PolicyConfig, Never>

    /// Internal subject for publishing config updates.
    private let configSubject = CurrentValueSubject<PolicyConfig, Never>(.default)

    /// The currently active policy configuration.
    private var currentConfig: PolicyConfig = .default

    /// The Config Service URL.
    private var configURL: URL?

    /// API key for authentication.
    private var apiKey: String?

    /// URL session for fetching configuration.
    /// Uses the pinned session if set, otherwise a default session.
    private var session: URLSession

    /// Periodic refresh task.
    private var refreshTask: Task<Void, Never>?

    /// Whether the manager has been started.
    private var isRunning = false

    /// File path for cached configuration.
    private let cacheDirectory: URL

    // MARK: - Constants

    private static let cacheFileName = "policy_cache.json.enc"
    /// Sidecar file holding the ECDSA signature of the cached config body
    /// (F5). Re-verified on every load — an attacker who overwrites the
    /// encrypted cache cannot forge a valid signature.
    private static let cacheSignatureFileName = "policy_cache.sig"
    /// Sidecar holding the raw (unencrypted) body bytes used when computing
    /// the signature. Without this we cannot re-verify on load — the AES
    /// layer is keyed by a device-local Keychain secret, so its ciphertext
    /// can't be used as the ECDSA message.
    private static let cacheBodyFileName = "policy_cache.body"
    /// Cache staleness threshold (30 days). Beyond this we assume the
    /// signing key may have rotated and discard rather than trust.
    private static let cacheMaxAgeSeconds: TimeInterval = 30 * 24 * 60 * 60
    private static let cacheKeyTag = "com.paymedia.pmss.config.cache.key"

    // MARK: - Initialization

    private init() {
        let config = URLSessionConfiguration.default
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 30
        self.session = URLSession(configuration: config)
        self.configPublisher = configSubject
            .receive(on: DispatchQueue.main)
            .eraseToAnyPublisher()

        let appSupport = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first!
        self.cacheDirectory = appSupport.appendingPathComponent("com.paymedia.pmss/config")
    }

    // MARK: - Secure Session

    /// Replaces the default URLSession with a certificate-pinned session.
    ///
    /// Called by CryptoShield when it registers with the SDK. After this call,
    /// all config fetches use the pinned session for MITM protection.
    ///
    /// - Parameter pinnedSession: A URLSession with certificate pinning enabled.
    public func setSecureSession(_ pinnedSession: URLSession) {
        self.session = pinnedSession
        PMSSLogger.shared.info(
            "ConfigManager: upgraded to pinned URLSession",
            module: "ConfigManager"
        )
    }

    // MARK: - Lifecycle

    /// Starts the configuration manager.
    ///
    /// Loads the cached config, fetches fresh config from the service,
    /// and starts the periodic refresh loop.
    ///
    /// - Parameters:
    ///   - configURL: The Config Service URL. Pass `nil` to use embedded defaults only.
    ///   - apiKey: The API key for service authentication.
    public func start(configURL: URL?, apiKey: String) async {
        self.configURL = configURL
        self.apiKey = apiKey
        self.isRunning = true

        // Try to load cached config first
        if let cached = loadCachedConfig() {
            applyConfig(cached)
            PMSSLogger.shared.info(
                "Loaded cached config: \(cached.policyId)",
                module: "ConfigManager"
            )
        }

        // Fetch fresh config
        await fetchConfig()

        // Start periodic refresh
        startRefreshLoop()

        PMSSLogger.shared.info("ConfigManager started", module: "ConfigManager")
    }

    /// Stops the configuration manager and cancels the refresh loop.
    public func stop() {
        refreshTask?.cancel()
        refreshTask = nil
        isRunning = false
        PMSSLogger.shared.info("ConfigManager stopped", module: "ConfigManager")
    }

    /// Forces an immediate configuration refresh from the Config Service.
    ///
    /// - Returns: The fetched ``PolicyConfig``, or `nil` if the fetch failed.
    @discardableResult
    public func forceRefresh() async -> PolicyConfig? {
        PMSSLogger.shared.info("Force refreshing configuration", module: "ConfigManager")
        return await fetchConfig()
    }

    /// Returns the currently active policy configuration.
    public func currentConfiguration() -> PolicyConfig {
        return currentConfig
    }

    // MARK: - Fetching

    /// Fetches configuration from the Config Service.
    @discardableResult
    private func fetchConfig() async -> PolicyConfig? {
        guard let url = configURL else {
            PMSSLogger.shared.debug(
                "No config URL configured, using defaults",
                module: "ConfigManager"
            )
            return nil
        }

        do {
            var request = URLRequest(url: url)
            request.httpMethod = "GET"
            request.setValue("application/json", forHTTPHeaderField: "Accept")

            if let apiKey = apiKey {
                request.setValue("Bearer \(apiKey)", forHTTPHeaderField: "Authorization")
            }

            let (data, response) = try await session.data(for: request)

            guard let httpResponse = response as? HTTPURLResponse,
                  (200...299).contains(httpResponse.statusCode) else {
                PMSSLogger.shared.warning(
                    "Config fetch failed with non-200 response",
                    module: "ConfigManager"
                )
                return nil
            }

            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            let config = try decoder.decode(PolicyConfig.self, from: data)

            // F3: verify ECDSA-P256 signature (was HMAC). The signature is
            // transported in the `hmac` field for back-compat with the
            // existing schema — the backend now ships a Base64 DER ECDSA
            // signature there instead of a hex HMAC.
            if let signatureB64 = config.hmac {
                let isValid = validateSignature(data: data, signatureBase64: signatureB64)
                guard isValid else {
                    PMSSLogger.shared.error(
                        "Config signature validation failed",
                        module: "ConfigManager"
                    )
                    return nil
                }
            }

            applyConfig(config)
            cacheConfig(config, body: data, signatureBase64: config.hmac)

            // Check for embedded kill switch payload
            await processKillSwitch(data: data)

            PMSSLogger.shared.info(
                "Fetched config: \(config.policyId) (v\(config.version))",
                module: "ConfigManager"
            )

            return config
        } catch {
            PMSSLogger.shared.warning(
                "Config fetch error: \(error.localizedDescription)",
                module: "ConfigManager"
            )
            return nil
        }
    }

    // MARK: - Kill Switch

    /// Outcome of processing the `kill_switch` block of a config response
    /// (F14). Android distinguishes the three bad cases (absent / malformed
    /// / signature-invalid) so the backend can tell a benign "no kill
    /// switch in effect" response from on-device tampering. iOS now mirrors.
    internal enum KillSwitchProcessingOutcome: Equatable {
        case absent
        case malformed
        case signatureInvalid
        case valid
        case expired
        case notYetValid
        case ttlExceeded
        case appIdMismatch
        case other(String)
    }

    /// Extracts and verifies a kill switch payload from the config response.
    ///
    /// Returns the outcome internally for testability; callers that only
    /// care about side-effects can ignore the return value.
    @discardableResult
    internal func processKillSwitch(data: Data) async -> KillSwitchProcessingOutcome {
        let json: [String: Any]?
        do {
            json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        } catch {
            // The outer response wasn't JSON at all — somebody else will
            // have rejected it; nothing for us to emit here.
            return .malformed
        }

        guard let killSwitchMap = json?["kill_switch"] as? [String: Any] else {
            return .absent // No kill switch in response (the common case)
        }

        guard let payload = killSwitchMap["payload"] as? String,
              let signature = killSwitchMap["signature"] as? String else {
            // Key present but fields are wrong shape — F14 CONFIG_TAMPERING.
            await emitConfigTampering(offender: "kill_switch:malformed")
            PMSSLogger.shared.warning(
                "Kill switch present but malformed — CONFIG_TAMPERING reported",
                module: "ConfigManager"
            )
            return .malformed
        }

        let signed = SignedKillSwitch(payload: payload, signature: signature)
        let appId = PMSS.shared.config?.appId ?? ""

        let result = await KillSwitchVerifier.shared.verify(
            signed,
            currentAppId: appId,
            currentSdkVersion: ThreatEvent.currentSDKVersion
        )

        PMSSLogger.shared.info(
            "Kill switch verification result: \(result.rawValue)",
            module: "ConfigManager"
        )

        switch result {
        case .invalidSignature:
            await emitConfigTampering(offender: "kill_switch:signature_invalid")
            return .signatureInvalid

        case .malformedPayload, .unknownAction:
            await emitConfigTampering(offender: "kill_switch:malformed")
            return .malformed

        case .valid:
            await PolicyEngine.shared.setKillSwitchActive(true)
            let event = ThreatEvent(
                appId: appId,
                deviceHash: "pending",
                sessionHash: "pending",
                module: .appShield,
                threatClass: .sdkKillSwitchActivated,
                severity: .high,
                actionTaken: .report,
                riskScore: 0
            )
            await PMSS.shared.reportThreat(event)
            return .valid

        case .expired:
            return .expired
        case .notYetValid:
            return .notYetValid
        case .ttlExceeded:
            return .ttlExceeded
        case .appIdMismatch:
            return .appIdMismatch
        case .versionMismatch, .replayDetected:
            return .other(result.rawValue)
        }
    }

    /// Emits a CONFIG_TAMPERING threat event (F14/F5 shared helper).
    private func emitConfigTampering(offender: String) async {
        let appId = PMSS.shared.config?.appId ?? "unknown"
        let event = ThreatEvent(
            appId: appId,
            deviceHash: "pending",
            sessionHash: "pending",
            module: .appShield,
            threatClass: .configTampering,
            severity: .high,
            actionTaken: .report,
            offenderPkg: offender,
            riskScore: 0
        )
        await PMSS.shared.reportThreat(event)
    }

    // MARK: - Validation

    /// Validates the ECDSA-P256 signature of a config payload (F3).
    ///
    /// The parameter name `signatureBase64` reflects the new scheme; the
    /// wire field is still called `hmac` for schema back-compat.
    internal func validateSignature(data: Data, signatureBase64: String) -> Bool {
        return ConfigSignatureVerifier.verify(payload: data, signatureBase64: signatureBase64)
    }

    // MARK: - Caching

    /// Caches the configuration to disk with encryption + persists the
    /// ECDSA signature and raw body as sidecars (F5).
    ///
    /// - Parameters:
    ///   - config: The decoded config (encrypted form written to disk).
    ///   - body: The raw response bytes over which the signature was
    ///     computed. Written plaintext so we can re-verify on load —
    ///     the signature itself is the tamper-evidence, not the AES.
    ///   - signatureBase64: ECDSA signature from the backend, or `nil`
    ///     if the response was unsigned (first-launch dev scenarios).
    private func cacheConfig(_ config: PolicyConfig, body: Data, signatureBase64: String?) {
        do {
            try FileManager.default.createDirectory(
                at: cacheDirectory,
                withIntermediateDirectories: true
            )

            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            let data = try encoder.encode(config)

            let encryptedData = try encryptData(data)
            let cacheURL = cacheDirectory.appendingPathComponent(Self.cacheFileName)
            try encryptedData.write(to: cacheURL, options: .completeFileProtection)

            let bodyURL = cacheDirectory.appendingPathComponent(Self.cacheBodyFileName)
            try body.write(to: bodyURL, options: .completeFileProtection)

            let sigURL = cacheDirectory.appendingPathComponent(Self.cacheSignatureFileName)
            if let sig = signatureBase64, let sigData = sig.data(using: .utf8) {
                try sigData.write(to: sigURL, options: .completeFileProtection)
            } else {
                // No signature — remove any stale sidecar so load-time
                // re-verification is skipped in a well-defined way.
                try? FileManager.default.removeItem(at: sigURL)
            }

            PMSSLogger.shared.debug("Config cached to disk", module: "ConfigManager")
        } catch {
            PMSSLogger.shared.warning(
                "Failed to cache config: \(error.localizedDescription)",
                module: "ConfigManager"
            )
        }
    }

    /// Loads a cached configuration from disk with F5 re-verification.
    ///
    /// Outcomes (mirror Android F5):
    /// - signature matches + cache fresh → apply
    /// - signature matches + cache > 30 days → INFO, discard (key rotation)
    /// - signature fails + cache ≤ 30 days → WARN, emit CONFIG_TAMPERING, discard
    /// - no signature sidecar at all → fall back to legacy behaviour (first
    ///   launch before F3 rollout); still bounded by the AES Keychain key.
    private func loadCachedConfig() -> PolicyConfig? {
        let cacheURL = cacheDirectory.appendingPathComponent(Self.cacheFileName)
        let bodyURL = cacheDirectory.appendingPathComponent(Self.cacheBodyFileName)
        let sigURL = cacheDirectory.appendingPathComponent(Self.cacheSignatureFileName)

        guard FileManager.default.fileExists(atPath: cacheURL.path) else {
            return nil
        }

        // F5: re-verify the signature if we have both body and signature
        // sidecars. Missing sidecars → first-launch legacy cache, accept.
        if FileManager.default.fileExists(atPath: bodyURL.path),
           FileManager.default.fileExists(atPath: sigURL.path) {
            do {
                let body = try Data(contentsOf: bodyURL)
                let sigData = try Data(contentsOf: sigURL)
                guard let sigBase64 = String(data: sigData, encoding: .utf8) else {
                    PMSSLogger.shared.warning(
                        "Cached config signature unreadable — discarding cache",
                        module: "ConfigManager"
                    )
                    return nil
                }

                let ageSeconds: TimeInterval = {
                    if let attrs = try? FileManager.default.attributesOfItem(atPath: cacheURL.path),
                       let mdate = attrs[.modificationDate] as? Date {
                        return Date().timeIntervalSince(mdate)
                    }
                    return 0
                }()

                let sigValid = ConfigSignatureVerifier.verify(
                    payload: body,
                    signatureBase64: sigBase64
                )

                if sigValid {
                    if ageSeconds > Self.cacheMaxAgeSeconds {
                        PMSSLogger.shared.info(
                            "Cached config is older than 30 days — assuming key rotation, discarding",
                            module: "ConfigManager"
                        )
                        return nil
                    }
                    // Fall through to decrypt + decode below.
                } else {
                    if ageSeconds <= Self.cacheMaxAgeSeconds {
                        PMSSLogger.shared.warning(
                            "Cached config signature INVALID — emitting CONFIG_TAMPERING, discarding",
                            module: "ConfigManager"
                        )
                        Task { await self.emitConfigTampering(offender: "config_cache:signature_invalid") }
                    } else {
                        PMSSLogger.shared.info(
                            "Cached config signature invalid AND stale — likely key rotation, discarding",
                            module: "ConfigManager"
                        )
                    }
                    return nil
                }
            } catch {
                PMSSLogger.shared.warning(
                    "Failed to re-verify cached config: \(error.localizedDescription)",
                    module: "ConfigManager"
                )
                return nil
            }
        }

        do {
            let encryptedData = try Data(contentsOf: cacheURL)
            let data = try decryptData(encryptedData)

            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            return try decoder.decode(PolicyConfig.self, from: data)
        } catch {
            PMSSLogger.shared.warning(
                "Failed to load cached config: \(error.localizedDescription)",
                module: "ConfigManager"
            )
            return nil
        }
    }

    // MARK: - Config Application

    /// Applies a new config and notifies subscribers.
    private func applyConfig(_ config: PolicyConfig) {
        currentConfig = config
        configSubject.send(config)

        // Update the policy engine
        Task {
            await PolicyEngine.shared.updatePolicy(config)
        }
    }

    // MARK: - Refresh Loop

    /// Starts the periodic config refresh loop.
    private func startRefreshLoop() {
        refreshTask?.cancel()
        refreshTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self = self else { break }
                let interval = await self.currentConfig.globalSettings.refreshIntervalSeconds
                try? await Task.sleep(nanoseconds: UInt64(interval) * 1_000_000_000)

                guard !Task.isCancelled else { break }
                await self.fetchConfig()
            }
        }
    }

    // MARK: - Encryption Helpers

    /// Encrypts data using AES-256-GCM.
    private func encryptData(_ data: Data) throws -> Data {
        let key = try getOrCreateCacheKey()
        let sealedBox = try AES.GCM.seal(data, using: key)
        guard let combined = sealedBox.combined else {
            throw SecureKeyStore.KeyStoreError.cryptoError("Failed to seal config data")
        }
        return combined
    }

    /// Decrypts AES-256-GCM encrypted data.
    private func decryptData(_ data: Data) throws -> Data {
        let key = try getOrCreateCacheKey()
        let sealedBox = try AES.GCM.SealedBox(combined: data)
        return try AES.GCM.open(sealedBox, using: key)
    }

    /// Gets or creates the cache encryption key.
    private func getOrCreateCacheKey() throws -> SymmetricKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.paymedia.pmss.keystore",
            kSecAttrAccount as String: Self.cacheKeyTag,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        if status == errSecSuccess, let keyData = result as? Data {
            return SymmetricKey(data: keyData)
        }

        // Generate new key
        var keyBytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, keyBytes.count, &keyBytes) == errSecSuccess else {
            throw SecureKeyStore.KeyStoreError.cryptoError("Failed to generate cache key")
        }

        let keyData = Data(keyBytes)
        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.paymedia.pmss.keystore",
            kSecAttrAccount as String: Self.cacheKeyTag,
            kSecValueData as String: keyData,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]

        SecItemAdd(addQuery as CFDictionary, nil)
        return SymmetricKey(data: keyData)
    }
}
