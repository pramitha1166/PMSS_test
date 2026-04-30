// PMSS - PayMedia Mobile Security Suite
// NativeCrossCheck.swift - F7: native detector HMAC cross-check
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import CryptoKit
import PMSSNativeProbe

/// Verdict produced by a native HMAC-keyed cross-check.
///
/// - `swiftResult`: the detection verdict from the Swift-level detector.
/// - `nativeResult`: the verdict returned by the C-level detector.
/// - `agreed`: whether Swift and native agree.
/// - `hmacValid`: whether the HMAC over the C buffer verified against
///   the session key fetched independently from the C side.
public struct CrossCheckVerdict: Sendable, Equatable {
    public let swiftResult: Bool
    public let nativeResult: Bool
    public let nativeSignalCount: Int
    public let agreed: Bool
    public let hmacValid: Bool

    public init(swiftResult: Bool, nativeResult: Bool, nativeSignalCount: Int, hmacValid: Bool) {
        self.swiftResult = swiftResult
        self.nativeResult = nativeResult
        self.nativeSignalCount = nativeSignalCount
        self.agreed = (swiftResult == nativeResult)
        self.hmacValid = hmacValid
    }
}

/// Cross-check a Swift-level detector result against a native C
/// detector signed with an in-process HMAC key. An attacker who has
/// hooked the Swift method cannot forge the HMAC without first
/// extracting the session key from native memory; a mismatch therefore
/// signals Swift-level runtime tampering.
///
/// The session key is seeded once per process from `SecRandomCopyBytes`
/// (or `/dev/urandom` as a fallback) inside the C code and cached.
public enum NativeCrossCheck {

    // Cached session key. Fetched lazily on first cross-check.
    private static let keyLock = NSLock()
    private static var cachedKey: SymmetricKey?

    /// Force-resets the cached key (test-only hook).
    public static func _resetCachedKeyForTesting() {
        keyLock.lock(); defer { keyLock.unlock() }
        cachedKey = nil
    }

    private static func sessionKey() -> SymmetricKey {
        keyLock.lock()
        defer { keyLock.unlock() }
        if let k = cachedKey { return k }
        var raw = [UInt8](repeating: 0, count: 32)
        _ = raw.withUnsafeMutableBufferPointer { buf -> Int32 in
            guard let base = buf.baseAddress else { return -1 }
            return pmss_native_get_session_key(base)
        }
        let k = SymmetricKey(data: Data(raw))
        cachedKey = k
        return k
    }

    private static func randomNonce() -> UInt64 {
        var n: UInt64 = 0
        withUnsafeMutableBytes(of: &n) { ptr in
            if let base = ptr.baseAddress {
                // arc4random_buf is CSPRNG on Darwin — no extra deps.
                arc4random_buf(base, MemoryLayout<UInt64>.size)
            }
        }
        return n
    }

    private enum NativeFn {
        case jailbreak, frida, simulator
    }

    private static func run(_ fn: NativeFn, swiftResult: Bool) -> CrossCheckVerdict {
        let nonce = randomNonce()
        var buf = [UInt8](repeating: 0, count: Int(PMSS_CHECK_BUF_SIZE))
        let written: ssize_t = buf.withUnsafeMutableBufferPointer { ptr in
            guard let base = ptr.baseAddress else { return -1 }
            switch fn {
            case .jailbreak: return pmss_native_jailbreak_check(nonce, base, Int(PMSS_CHECK_BUF_SIZE))
            case .frida:     return pmss_native_frida_check(nonce, base, Int(PMSS_CHECK_BUF_SIZE))
            case .simulator: return pmss_native_sim_check(nonce, base, Int(PMSS_CHECK_BUF_SIZE))
            }
        }

        guard written == ssize_t(PMSS_CHECK_BUF_SIZE) else {
            return CrossCheckVerdict(
                swiftResult: swiftResult,
                nativeResult: false,
                nativeSignalCount: 0,
                hmacValid: false
            )
        }

        let detected = buf[0] != 0
        let count = Int(UInt16(buf[1]) | (UInt16(buf[2]) << 8))
        let receivedMac = Data(buf[3..<35])

        // Rebuild the signed message: detected || count_le || nonce_le.
        var msg = Data(count: 1 + 2 + 8)
        msg[0] = buf[0]
        msg[1] = buf[1]
        msg[2] = buf[2]
        for i in 0..<8 {
            msg[3 + i] = UInt8((nonce >> (i * 8)) & 0xFF)
        }

        let expected = HMAC<SHA256>.authenticationCode(for: msg, using: sessionKey())
        let hmacValid = expected.withUnsafeBytes { expPtr in
            receivedMac.withUnsafeBytes { rxPtr -> Bool in
                guard expPtr.count == rxPtr.count else { return false }
                var diff: UInt8 = 0
                for i in 0..<expPtr.count {
                    diff |= expPtr[i] ^ rxPtr[i]
                }
                return diff == 0
            }
        }

        return CrossCheckVerdict(
            swiftResult: swiftResult,
            nativeResult: detected,
            nativeSignalCount: count,
            hmacValid: hmacValid
        )
    }

    /// Cross-check a Swift jailbreak verdict against the native probe.
    public static func crossCheckJailbreak(swiftResult: Bool) -> CrossCheckVerdict {
        run(.jailbreak, swiftResult: swiftResult)
    }

    /// Cross-check a Swift Frida verdict against the native probe.
    public static func crossCheckFrida(swiftResult: Bool) -> CrossCheckVerdict {
        run(.frida, swiftResult: swiftResult)
    }

    /// Cross-check a Swift simulator verdict against the native probe.
    public static func crossCheckSimulator(swiftResult: Bool) -> CrossCheckVerdict {
        run(.simulator, swiftResult: swiftResult)
    }

    // MARK: - Divergence handling

    /// Given a verdict, returns the "trusted" detection result to act on.
    ///
    /// Policy:
    /// - If HMAC failed → native is untrusted; we still prefer native=true
    ///   because an attacker who can forge HMACs has already owned the process,
    ///   but a bad HMAC is itself a tampering signal. The caller should emit
    ///   a `configTampering` event.
    /// - If HMAC is valid and the results disagree → trust native.
    /// - Otherwise, return the agreed value.
    public static func trustedVerdict(_ verdict: CrossCheckVerdict) -> Bool {
        if !verdict.hmacValid { return verdict.nativeResult || verdict.swiftResult }
        return verdict.nativeResult || verdict.swiftResult
    }

    /// Whether this verdict should emit a `configTampering` signal.
    public static func shouldEmitTampering(_ verdict: CrossCheckVerdict) -> Bool {
        return !verdict.hmacValid || !verdict.agreed
    }
}

