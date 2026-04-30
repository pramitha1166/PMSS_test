// PMSS - PayMedia Mobile Security Suite
// NativeProbeWrapper.swift - Swift wrapper for native C jailbreak probe
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import PMSSNativeProbe

/// Swift wrapper that calls the native C jailbreak probe and maps
/// the returned bitmask to `JailbreakSignal` instances.
///
/// The native probe uses inline ARM64 assembly (`svc #0x80`) to bypass
/// all userspace hooking frameworks (Substrate, Substitute, libhooker,
/// Shadow, A-Bypass, Liberty Lite, Choicy).
public struct NativeJailbreakProbe: Sendable {

    /// Signal bit mapping: (bit position, signal type, description, weight)
    private static let signalMap: [(UInt64, JailbreakSignalType, String, Double)] = [
        (PMSS_SIG_JB_FILE_CYDIA,      .nativeSyscallFileExists,  "Native: Cydia/Sileo app via raw syscall", 0.95),
        (PMSS_SIG_JB_FILE_SILEO,      .nativeSyscallFileExists,  "Native: Sileo app via raw syscall", 0.95),
        (PMSS_SIG_JB_FILE_SUBSTRATE,   .nativeSyscallFileExists,  "Native: MobileSubstrate via raw syscall", 0.98),
        (PMSS_SIG_JB_FILE_SUBSTITUTE,  .nativeSyscallFileExists,  "Native: libsubstitute via raw syscall", 0.98),
        (PMSS_SIG_JB_FILE_LIBHOOKER,   .nativeSyscallFileExists,  "Native: libhooker via raw syscall", 0.98),
        (PMSS_SIG_JB_FILE_SSH,         .nativeSyscallFileExists,  "Native: SSH/bash binary via raw syscall", 0.90),
        (PMSS_SIG_JB_FILE_APT,         .nativeSyscallFileExists,  "Native: APT/dpkg artifacts via raw syscall", 0.90),
        (PMSS_SIG_JB_SANDBOX_WRITE,    .nativeSandboxEscape,      "Native: Sandbox write succeeded via raw syscall", 1.0),
        (PMSS_SIG_JB_FSTAB_MODIFIED,   .nativeFstabModified,      "Native: /etc/fstab shows writable root", 0.95),
        (PMSS_SIG_JB_FORK_ALLOWED,     .nativeForkAllowed,        "Native: fork() succeeded via raw syscall", 1.0),
        (PMSS_SIG_JB_DYLIB_INJECTED,   .nativeDylibInjected,      "Native: Hooking framework dylib detected", 0.95),
        (PMSS_SIG_JB_SYMLINK,          .nativeSymlinkDetected,    "Native: Suspicious symlink via raw lstat", 0.80),
        (PMSS_SIG_JB_ENV_INJECTED,     .nativeEnvInjected,        "Native: DYLD_INSERT_LIBRARIES set", 0.95),
        (PMSS_SIG_TIMING_ANOMALY,      .nativeTimingAnomaly,      "Native: Syscall timing anomaly (hooks detected)", 0.85),
        (PMSS_SIG_HOOK_SYMBOL,         .nativeHookSymbolFound,    "Native: Hooking framework symbol resolvable", 0.95),
        (PMSS_SIG_MACHO_TAMPERED,      .nativeMachoTampered,      "Native: Mach-O code signature missing/invalid", 0.90),
        (PMSS_SIG_FRIDA_PORT,          .nativeFridaDetected,      "Native: Frida port or binary detected", 0.95),
        (PMSS_SIG_PKG_MANAGER,         .nativePackageManager,     "Native: Package manager database via raw stat", 0.90),
        (PMSS_SIG_WRITABLE_ROOT,       .nativeWritableRoot,       "Native: Root filesystem writable via raw access", 1.0),
        (PMSS_SIG_FUNC_REDIRECTED,     .nativeFuncRedirected,     "Native: libc function redirected by hook", 0.95),
    ]

    public init() {}

    /// Execute the native probe and return jailbreak signals.
    ///
    /// On non-ARM64 platforms (simulator), returns an empty array.
    public func probe() -> [JailbreakSignal] {
        let mask = pmss_ios_probe()
        if mask == 0 { return [] }

        var signals: [JailbreakSignal] = []
        for (bit, type, desc, weight) in Self.signalMap {
            if mask & bit != 0 {
                signals.append(JailbreakSignal(
                    type: type,
                    description: desc,
                    weight: weight
                ))
            }
        }
        return signals
    }
}
