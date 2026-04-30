// PMSS - PayMedia Mobile Security Suite
// NativeKill.swift - F8: hard native kill + persistent block flag
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import PMSSNativeProbe
#if canImport(Security)
import Security
#endif

/// Hard-to-bypass termination helper.
///
/// On device ARM64 this invokes a raw `svc #0x80` with `SYS_exit = 1`.
/// Hooks on `exit`, `_exit`, `abort`, or `__cxa_atexit` are bypassed —
/// only a kernel-level patch can intercept the trap.
///
/// On simulator and non-arm64 hosts (including the macOS host SPM
/// uses for `swift build`), the function falls back to `_exit(code)`.
public enum NativeKill {
    public static func terminate(code: Int32 = 1) -> Never {
        // Persist a "kill requested" marker so a cold-start restart is
        // also blocked. Caller should normally set this flag explicitly
        // before calling terminate(); this is a belt-and-braces double
        // write in case someone shortcut that path.
        KillEnforcement.shared.markKillRequested(reason: "native_terminate", timestampMs: nowMs())

        pmss_native_kill(code)
        // Unreachable; pmss_native_kill is noreturn.
        _exit(code)
    }

    private static func nowMs() -> Int64 {
        Int64(Date().timeIntervalSince1970 * 1000.0)
    }
}

// MARK: - Persistent enforcement flag (F8)

/// Keychain-backed "kill requested" flag. Written just before the app
/// kills itself; read at the very start of ``PMSS.initialize`` so that
/// a cold launch of the app after a kill is enforced even before the
/// device is unlocked.
///
/// - Note: The item is stored with `kSecAttrAccessibleAlways` so that
///   the flag is readable before the user unlocks the device — the
///   entire point is to enforce the kill on cold start. The value
///   itself is an integrity marker, not a secret.
public final class KillEnforcement: @unchecked Sendable {

    public static let shared = KillEnforcement()

    private static let service = "lk.paymedia.pmss.enforcement"
    private static let account = "kill_requested"

    public struct Record: Codable, Equatable, Sendable {
        public var killRequested: Bool
        public var killReason: String
        public var killTimestamp: Int64

        public init(killRequested: Bool, killReason: String, killTimestamp: Int64) {
            self.killRequested = killRequested
            self.killReason = killReason
            self.killTimestamp = killTimestamp
        }
    }

    private let lock = NSLock()
    // In-memory fallback for platforms where the Keychain is unavailable
    // (e.g., SPM CLI tests on a host where Security is restricted).
    private var memoryRecord: Record?

    private init() {}

    public func markKillRequested(reason: String, timestampMs: Int64) {
        let rec = Record(killRequested: true, killReason: reason, killTimestamp: timestampMs)
        lock.lock(); defer { lock.unlock() }
        memoryRecord = rec
        guard let data = try? JSONEncoder().encode(rec) else { return }
        writeKeychain(data: data)
    }

    public func readKillRequested() -> Record? {
        lock.lock(); defer { lock.unlock() }
        if let rec = readKeychain() { return rec }
        return memoryRecord
    }

    /// Clears the persistent kill flag. Internal by convention — Swift
    /// has no call-site-caller check equivalent to Kotlin's
    /// `assertInternalCaller`, so we rely on the `internal` access level
    /// to keep this inside the PMSS module. Exported as `public` only
    /// so test targets can reset state; production code should never
    /// call this outside the killswitch expiry/revoke paths.
    public func clearKillRequested() {
        lock.lock(); defer { lock.unlock() }
        memoryRecord = nil
        deleteKeychain()
    }

    // MARK: - Keychain I/O

    private func writeKeychain(data: Data) {
        #if canImport(Security)
        let base: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account
        ]
        SecItemDelete(base as CFDictionary)
        var add = base
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAlways
        _ = SecItemAdd(add as CFDictionary, nil)
        #endif
    }

    private func readKeychain() -> Record? {
        #if canImport(Security)
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var out: AnyObject?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        guard status == errSecSuccess, let data = out as? Data else { return nil }
        return try? JSONDecoder().decode(Record.self, from: data)
        #else
        return nil
        #endif
    }

    private func deleteKeychain() {
        #if canImport(Security)
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account
        ]
        SecItemDelete(q as CFDictionary)
        #endif
    }
}
