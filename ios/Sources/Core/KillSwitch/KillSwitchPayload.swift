// PMSS - PayMedia Mobile Security Suite
// KillSwitchPayload.swift - Remote enforcement kill switch with ECDSA verification
// Copyright (c) 2025 PayMedia. All rights reserved.
//
// The kill switch allows the backend to remotely downgrade enforcement actions
// (BLOCK/KILL → REPORT) when a critical SDK bug is discovered. It does NOT
// disable detection or event reporting — only the user-visible enforcement.
//
// SECURITY: The payload must be signed with an offline ECDSA-P256 private key.
// The SDK embeds the corresponding public key at build time. Even if the backend
// is fully compromised, an attacker cannot forge a valid kill switch payload.

import Foundation
import CryptoKit

// MARK: - Payload Model

/// A signed kill switch payload received from the backend.
///
/// ## Security Properties
/// - Signed with ECDSA-P256 using an offline private key
/// - Time-bounded: mandatory `expiresAt` with max TTL of 72 hours
/// - Version-scoped: targets specific SDK version ranges
/// - App-scoped: targets a specific `appId`
/// - Action: only downgrades enforcement, never disables detection
public struct KillSwitchPayload: Codable, Sendable {

    /// The action to take. Currently only "disable_enforcement" is supported.
    public let action: String

    /// The app ID this kill switch applies to.
    public let appId: String

    /// SemVer range of SDK versions this applies to (e.g., ">=2.1.3 <2.1.5").
    public let sdkVersions: String

    /// When this payload was issued (ISO-8601 UTC).
    public let issuedAt: Date

    /// When this payload expires (ISO-8601 UTC). Max 72 hours from issuedAt.
    public let expiresAt: Date

    /// Unique nonce to prevent replay attacks.
    public let nonce: String

    /// Human-readable reason for the kill switch activation.
    public let reason: String

    enum CodingKeys: String, CodingKey {
        case action
        case appId = "app_id"
        case sdkVersions = "sdk_versions"
        case issuedAt = "issued_at"
        case expiresAt = "expires_at"
        case nonce
        case reason
    }
}

/// A kill switch payload with its ECDSA signature.
public struct SignedKillSwitch: Codable, Sendable {
    /// The JSON-encoded payload.
    public let payload: String

    /// Base64-encoded ECDSA-P256 signature of the payload bytes.
    public let signature: String
}

// MARK: - Verifier

/// Verifies and manages the kill switch state.
///
/// ## Verification Steps
/// 1. Verify ECDSA-P256 signature against the embedded public key
/// 2. Decode and validate the payload fields
/// 3. Check `appId` matches the running app
/// 4. Check `sdkVersions` range includes this SDK version
/// 5. Check `expiresAt` > now AND `issuedAt` < now
/// 6. Check `expiresAt - issuedAt` <= 72 hours (hardcoded max TTL)
/// 7. Check nonce hasn't been seen before
///
/// ## Thread Safety
/// Implemented as an actor for safe concurrent access.
public actor KillSwitchVerifier {

    /// Shared instance.
    public static let shared = KillSwitchVerifier()

    /// Maximum TTL for a kill switch payload (72 hours).
    private static let maxTTLSeconds: TimeInterval = 72 * 60 * 60

    /// The embedded ECDSA-P256 public key for signature verification.
    /// In production, this is the public half of an offline-generated key pair.
    /// The private key NEVER exists on any server — it lives on an air-gapped HSM.
    ///
    /// Replace this with your actual public key (Base64-encoded DER).
    /// Matches the Android `EMBEDDED_PUBLIC_KEY_BASE64` constant naming (F1).
    internal static let embeddedPublicKeyBase64 = "REPLACE_WITH_ACTUAL_KILLSWITCH_PUBLIC_KEY"

    /// Placeholder sentinel — kept as a separate constant so a lint pass
    /// or a future attacker cannot flip the check by rewriting only one
    /// of the two strings at rest.
    private static let embeddedPublicKeyPlaceholder = "REPLACE_WITH_ACTUAL_KILLSWITCH_PUBLIC_KEY"

    /// Precomputed SHA-256 of the Base64-decoded embedded public key, as a
    /// defence-in-depth cross-check (mirrors the Kotlin↔native `.so` hash
    /// handshake from Android F1, adapted to Swift-only: one codepath
    /// Base64-decodes the key, the other pre-computes the expected hash).
    /// Lazily initialised because the actual pubkey isn't known at check-in.
    private static let embeddedPublicKeyExpectedSha256: String? = {
        guard embeddedPublicKeyBase64 != embeddedPublicKeyPlaceholder,
              let keyData = Data(base64Encoded: embeddedPublicKeyBase64) else {
            return nil
        }
        let hash = SHA256.hash(data: keyData)
        return hash.map { String(format: "%02x", $0) }.joined()
    }()

    // MARK: - Nonce Persistence Keys (F6)

    /// Keychain service for persisted replay-protection state.
    private static let keychainService = "lk.paymedia.pmss.killswitch"

    /// Account key for the JSON-encoded accepted nonce list.
    private static let nonceAccount = "seen_nonces"

    /// Account key for the monotonic max-issued-at epoch (ms).
    private static let maxIssuedAtAccount = "max_issued_at_epoch_ms"

    /// Upper bound on persisted nonces — prevents unbounded Keychain growth.
    private static let maxPersistedNonces = 1024

    /// When the cache overflows, this many oldest entries are dropped.
    private static let nonceDropBatch = 512

    /// Whether enforcement is currently downgraded.
    private var isEnforcementDisabled = false

    /// When the current kill switch expires (nil if not active).
    private var expiresAt: Date?

    /// Previously seen nonces for replay protection. Insertion-ordered so
    /// that overflow drops the OLDEST half — `Set` would not preserve order.
    private var seenNonces: [String] = []

    /// Fast O(1) membership lookup; kept in sync with `seenNonces`.
    private var seenNonceSet: Set<String> = []

    /// Highest `issuedAt.epochMs` we have ever accepted. A new payload with
    /// a strictly smaller `issuedAt` is treated as a replay even if the
    /// nonce itself is novel (covers nonce-exhaustion by a rewind attacker).
    private var maxIssuedAtEpochMs: Int64 = 0

    /// Whether persisted nonce state has been hydrated this process.
    private var nonceStateLoaded = false

    /// Whether Keychain persistence is available on this device. When
    /// `false` we fall back to in-memory only and log a WARN once.
    private var noncePersistenceAvailable = true

    /// Auto-recovery check task.
    private var recoveryTask: Task<Void, Never>?

    // MARK: - Public API

    /// Whether the kill switch is currently active (enforcement downgraded).
    public var isActive: Bool {
        guard isEnforcementDisabled, let expiry = expiresAt else {
            return false
        }
        if Date() >= expiry {
            // Expired — auto-recover
            isEnforcementDisabled = false
            expiresAt = nil
            PMSSLogger.shared.info(
                "Kill switch expired, enforcement restored",
                module: "KillSwitch"
            )
            return false
        }
        return true
    }

    /// Verifies a signed kill switch payload and activates it if valid.
    ///
    /// - Parameters:
    ///   - signedPayload: The signed kill switch from the backend.
    ///   - currentAppId: The running app's ID.
    ///   - currentSdkVersion: The SDK version string.
    /// - Returns: `.valid` if activated, or a specific rejection reason.
    ///
    /// Module-internal (F12): `ConfigManager` is the only intended caller
    /// and lives inside the same `Core` target. Swift's `internal` modifier
    /// is enforced by the compiler at module boundaries — no runtime
    /// stack-trace check is required (stronger than Kotlin's `internal`).
    internal func verify(
        _ signedPayload: SignedKillSwitch,
        currentAppId: String,
        currentSdkVersion: String
    ) -> VerificationResult {
        // Hydrate persisted replay state on first call (F6).
        loadPersistedNonceStateIfNeeded()

        // 1. Verify ECDSA signature
        guard verifySignature(
            payload: signedPayload.payload,
            signature: signedPayload.signature
        ) else {
            PMSSLogger.shared.warning(
                "Kill switch rejected: invalid signature",
                module: "KillSwitch"
            )
            return .invalidSignature
        }

        // 2. Decode payload
        guard let payloadData = signedPayload.payload.data(using: .utf8),
              let payload = try? JSONDecoder.pmssDecoder.decode(
                KillSwitchPayload.self, from: payloadData
              ) else {
            return .malformedPayload
        }

        // 3. Validate action
        guard payload.action == "disable_enforcement" else {
            return .unknownAction
        }

        // 4. Check app ID
        guard payload.appId == currentAppId else {
            return .appIdMismatch
        }

        // 5. Check SDK version range
        guard versionInRange(currentSdkVersion, range: payload.sdkVersions) else {
            return .versionMismatch
        }

        // 6. Check time bounds
        let now = Date()
        guard payload.issuedAt <= now else {
            return .notYetValid
        }
        guard payload.expiresAt > now else {
            return .expired
        }

        // 7. Check max TTL (hardcoded 72h — cannot be overridden by payload)
        let ttl = payload.expiresAt.timeIntervalSince(payload.issuedAt)
        guard ttl <= Self.maxTTLSeconds else {
            PMSSLogger.shared.warning(
                "Kill switch rejected: TTL \(Int(ttl))s exceeds max \(Int(Self.maxTTLSeconds))s",
                module: "KillSwitch"
            )
            return .ttlExceeded
        }

        // 8. Check replay (nonce) + monotonic issuedAt (F6)
        let issuedAtMs = Int64(payload.issuedAt.timeIntervalSince1970 * 1000)
        if issuedAtMs < maxIssuedAtEpochMs {
            PMSSLogger.shared.warning(
                "Kill switch rejected: issuedAt \(issuedAtMs)ms < maxIssuedAt "
                + "\(maxIssuedAtEpochMs)ms (replay / rewind)",
                module: "KillSwitch"
            )
            return .replayDetected
        }
        guard !seenNonceSet.contains(payload.nonce) else {
            return .replayDetected
        }

        recordAcceptedNonce(payload.nonce, issuedAtMs: issuedAtMs)

        // All checks passed — activate
        isEnforcementDisabled = true
        expiresAt = payload.expiresAt

        PMSSLogger.shared.warning(
            "Kill switch ACTIVATED: \(payload.reason). Expires: \(payload.expiresAt). "
            + "Enforcement downgraded to REPORT.",
            module: "KillSwitch"
        )

        startRecoveryTimer()

        return .valid
    }

    /// Manually deactivates the kill switch (restores enforcement).
    ///
    /// Module-internal (F12): prevents host apps from clearing a
    /// legitimately-activated kill switch via reflection or SDK API
    /// abuse. Swift's `internal` access is compiler-enforced at module
    /// boundaries — no runtime caller check is required.
    internal func deactivate() {
        isEnforcementDisabled = false
        expiresAt = nil
        recoveryTask?.cancel()
        recoveryTask = nil
        PMSSLogger.shared.info(
            "Kill switch manually deactivated, enforcement restored",
            module: "KillSwitch"
        )
    }

    /// Downgrades an action if the kill switch is active.
    ///
    /// BLOCK and KILL are downgraded to REPORT. WARN is downgraded to REPORT.
    /// ALLOW and REPORT pass through unchanged.
    ///
    /// - Parameter action: The original policy action.
    /// - Returns: The (possibly downgraded) action.
    public func applyKillSwitch(to action: PMSSAction) -> PMSSAction {
        guard isActive else { return action }

        switch action {
        case .kill, .block, .warn:
            return .report
        case .report, .allow:
            return action
        }
    }

    // MARK: - Signature Verification

    private func verifySignature(payload: String, signature: String) -> Bool {
        // F1: fail-closed if the per-tenant build pipeline never replaced
        // the placeholder. Matches the Android EMBEDDED_PUBLIC_KEY_BASE64
        // check in `KillSwitchVerifier.kt`.
        guard Self.embeddedPublicKeyBase64 != Self.embeddedPublicKeyPlaceholder else {
            PMSSLogger.shared.error(
                "Kill switch public key not configured — rejecting all payloads",
                module: "KillSwitch"
            )
            return false
        }

        guard let payloadData = payload.data(using: .utf8),
              let signatureData = Data(base64Encoded: signature),
              let publicKeyData = Data(base64Encoded: Self.embeddedPublicKeyBase64) else {
            return false
        }

        // F1 defence-in-depth: re-hash the decoded public key and compare
        // against the precomputed constant. On Android the same cross-check
        // straddles the JNI boundary (Kotlin↔mbedTLS .so). On iOS both
        // sides are Swift, but an attacker who patches the Base64 string
        // in-place at runtime (e.g. via Frida) still has to keep the two
        // representations consistent.
        let actualHash = SHA256.hash(data: publicKeyData)
            .map { String(format: "%02x", $0) }.joined()
        guard let expectedHash = Self.embeddedPublicKeyExpectedSha256,
              actualHash == expectedHash else {
            PMSSLogger.shared.error(
                "Kill switch public key hash mismatch — possible runtime tamper",
                module: "KillSwitch"
            )
            return false
        }

        do {
            let publicKey = try P256.Signing.PublicKey(derRepresentation: publicKeyData)
            let ecdsaSignature = try P256.Signing.ECDSASignature(derRepresentation: signatureData)
            return publicKey.isValidSignature(ecdsaSignature, for: payloadData)
        } catch {
            PMSSLogger.shared.error(
                "Kill switch signature verification error: \(error)",
                module: "KillSwitch"
            )
            return false
        }
    }

    // MARK: - Nonce Persistence (F6)

    /// Loads persisted nonce list + monotonic issuedAt bound from Keychain.
    /// Fail-soft: if the Keychain is unavailable (simulator without
    /// entitlement, locked state), log WARN once and stay in-memory only.
    private func loadPersistedNonceStateIfNeeded() {
        guard !nonceStateLoaded else { return }
        nonceStateLoaded = true

        if let nonceJson = readKeychainString(account: Self.nonceAccount),
           let data = nonceJson.data(using: .utf8),
           let arr = try? JSONDecoder().decode([String].self, from: data) {
            self.seenNonces = arr
            self.seenNonceSet = Set(arr)
        }

        if let issuedStr = readKeychainString(account: Self.maxIssuedAtAccount),
           let ms = Int64(issuedStr) {
            self.maxIssuedAtEpochMs = ms
        }
    }

    /// Records an accepted nonce: updates in-memory state, enforces the
    /// 1024-entry cap (drops oldest 512 on overflow), and persists both
    /// the nonce list and the monotonic issuedAt bound to Keychain.
    private func recordAcceptedNonce(_ nonce: String, issuedAtMs: Int64) {
        seenNonces.append(nonce)
        seenNonceSet.insert(nonce)

        if seenNonces.count > Self.maxPersistedNonces {
            let dropped = seenNonces.prefix(Self.nonceDropBatch)
            seenNonces.removeFirst(Self.nonceDropBatch)
            for n in dropped { seenNonceSet.remove(n) }
        }

        if issuedAtMs > maxIssuedAtEpochMs {
            maxIssuedAtEpochMs = issuedAtMs
        }

        persistNonceState()
    }

    private func persistNonceState() {
        guard noncePersistenceAvailable else { return }

        let encoder = JSONEncoder()
        guard let data = try? encoder.encode(seenNonces),
              let json = String(data: data, encoding: .utf8) else {
            return
        }

        let okNonces = writeKeychainString(account: Self.nonceAccount, value: json)
        let okIssued = writeKeychainString(
            account: Self.maxIssuedAtAccount,
            value: String(maxIssuedAtEpochMs)
        )

        if !(okNonces && okIssued) {
            noncePersistenceAvailable = false
            PMSSLogger.shared.warning(
                "Nonce persistence unavailable — replay protection degraded until restart",
                module: "KillSwitch"
            )
        }
    }

    private func readKeychainString(account: String) -> String? {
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
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    @discardableResult
    private func writeKeychainString(account: String, value: String) -> Bool {
        guard let data = value.data(using: .utf8) else { return false }

        let base: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: account
        ]

        let attrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]

        let updateStatus = SecItemUpdate(base as CFDictionary, attrs as CFDictionary)
        if updateStatus == errSecSuccess { return true }

        if updateStatus == errSecItemNotFound {
            var addQuery = base
            for (k, v) in attrs { addQuery[k] = v }
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            return addStatus == errSecSuccess
        }

        return false
    }

    // MARK: - Version Range Matching

    /// Simple SemVer range check. Supports ">=X.Y.Z <A.B.C" format.
    private func versionInRange(_ version: String, range: String) -> Bool {
        let parts = range.split(separator: " ")
        for part in parts {
            let trimmed = String(part)
            if trimmed.hasPrefix(">=") {
                let minVersion = String(trimmed.dropFirst(2))
                if compareVersions(version, minVersion) < 0 { return false }
            } else if trimmed.hasPrefix(">") {
                let minVersion = String(trimmed.dropFirst(1))
                if compareVersions(version, minVersion) <= 0 { return false }
            } else if trimmed.hasPrefix("<=") {
                let maxVersion = String(trimmed.dropFirst(2))
                if compareVersions(version, maxVersion) > 0 { return false }
            } else if trimmed.hasPrefix("<") {
                let maxVersion = String(trimmed.dropFirst(1))
                if compareVersions(version, maxVersion) >= 0 { return false }
            } else if trimmed.hasPrefix("=") {
                let exactVersion = String(trimmed.dropFirst(1))
                if compareVersions(version, exactVersion) != 0 { return false }
            }
        }
        return true
    }

    private func compareVersions(_ a: String, _ b: String) -> Int {
        let aParts = a.split(separator: ".").compactMap { Int($0) }
        let bParts = b.split(separator: ".").compactMap { Int($0) }
        let count = max(aParts.count, bParts.count)
        for i in 0..<count {
            let aVal = i < aParts.count ? aParts[i] : 0
            let bVal = i < bParts.count ? bParts[i] : 0
            if aVal < bVal { return -1 }
            if aVal > bVal { return 1 }
        }
        return 0
    }

    // MARK: - Auto-Recovery

    private func startRecoveryTimer() {
        recoveryTask?.cancel()
        guard let expiry = expiresAt else { return }
        let delay = expiry.timeIntervalSinceNow

        recoveryTask = Task { [weak self] in
            do {
                try await Task.sleep(nanoseconds: UInt64(max(0, delay) * 1_000_000_000))
            } catch { return }
            guard let self = self else { return }
            await self.deactivate()
        }
    }

    // MARK: - Verification Result

    public enum VerificationResult: String, Sendable {
        case valid
        case invalidSignature
        case malformedPayload
        case unknownAction
        case appIdMismatch
        case versionMismatch
        case notYetValid
        case expired
        case ttlExceeded
        case replayDetected
    }
}

// MARK: - JSON Decoder Extension

private extension JSONDecoder {
    static let pmssDecoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }()
}
