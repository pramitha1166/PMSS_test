// PMSS - PayMedia Mobile Security Suite
// FridaDetector.swift - Frida dynamic instrumentation detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core
#if canImport(Darwin)
import Darwin
#endif
#if canImport(MachO)
import MachO
#endif

/// Result of a Frida detection scan.
///
/// Contains the overall detection verdict and the list of individual
/// signals that were triggered during the scan.
public struct FridaDetectionResult: Sendable {
    /// Whether Frida was detected by any signal.
    public let isDetected: Bool

    /// The individual detection signals that were triggered.
    public let triggeredSignals: [Signal]

    /// Individual Frida detection signals.
    public enum Signal: String, Sendable, CaseIterable {
        /// Frida-related files found on the filesystem.
        case fridaFilesFound
        /// Cynject (Cydia Impactor injector) binary found.
        case cynjectFound
        /// Frida agent or gadget loaded as a dylib image.
        case fridaDylibLoaded
        /// Frida's default listening port (27042) is open.
        case fridaPortOpen
        /// Frida gadget found inside the app bundle.
        case fridaGadgetInBundle
        /// Frida symbols resolvable via dynamic linker.
        case fridaSymbolsResolvable
    }
}

/// Detects the presence of the Frida dynamic instrumentation framework.
///
/// Frida is a powerful reverse engineering tool that injects a JavaScript
/// engine into running processes. This detector uses multiple independent
/// signals to identify Frida's presence:
///
/// 1. **Filesystem checks** - Known Frida installation paths.
/// 2. **Cynject detection** - Cydia Impactor's injection binary.
/// 3. **Dylib scanning** - Loaded images matching Frida patterns.
/// 4. **Port scanning** - Frida's default TCP port (27042).
/// 5. **Bundle inspection** - Frida gadget embedded in the app.
/// 6. **Symbol resolution** - Frida's exported dynamic symbols.
///
/// ## Thread Safety
///
/// `FridaDetector` is implemented as a `Sendable` struct with no mutable
/// state. All detection methods are pure functions safe to call concurrently.
public struct FridaDetector: Sendable {

    /// Shared detector instance.
    public static let shared = FridaDetector()

    // MARK: - Known Paths

    /// Filesystem paths associated with Frida installations.
    private static let fridaPaths: [String] = [
        "/usr/lib/frida",
        "/usr/bin/frida-server",
        "/usr/local/lib/frida",
        "/usr/sbin/frida-server",
        "/usr/local/bin/frida-server",
        "/usr/lib/frida/frida-agent.dylib",
        "/usr/local/lib/frida/frida-agent.dylib"
    ]

    /// Filesystem paths associated with cynject.
    private static let cynjectPaths: [String] = [
        "/usr/bin/cynject",
        "/usr/local/bin/cynject"
    ]

    /// Dylib image name patterns associated with Frida.
    private static let fridaDylibPatterns: [String] = [
        "frida",
        "FridaGadget",
        "frida-agent",
        "frida-gadget"
    ]

    /// Known Frida symbol names for dlsym checks.
    private static let fridaSymbols: [String] = [
        "frida_agent_main",
        "gum_script_backend_obtain_qjs"
    ]

    /// Frida's default listening port.
    private static let fridaDefaultPort: UInt16 = 27042

    // MARK: - Public API

    /// Runs all Frida detection checks and returns a combined result.
    ///
    /// Each check is independent and runs regardless of whether prior
    /// checks have already detected Frida.
    ///
    /// - Returns: A ``FridaDetectionResult`` with the overall verdict and triggered signals.
    public func detect() -> FridaDetectionResult {
        var signals: [FridaDetectionResult.Signal] = []

        if checkFridaFiles() {
            signals.append(.fridaFilesFound)
        }

        if checkCynject() {
            signals.append(.cynjectFound)
        }

        if checkFridaDylibs() {
            signals.append(.fridaDylibLoaded)
        }

        if checkFridaPort() {
            signals.append(.fridaPortOpen)
        }

        if checkFridaGadgetInBundle() {
            signals.append(.fridaGadgetInBundle)
        }

        if checkFridaSymbols() {
            signals.append(.fridaSymbolsResolvable)
        }

        // F7: HMAC-keyed cross-check — catches Swift-level hooks that
        // mask Frida presence. A bad HMAC or a disagreement both yield
        // a `configTampering` event (fire-and-forget). When native and
        // Swift disagree we trust native.
        let swiftDetected = !signals.isEmpty
        let verdict = NativeCrossCheck.crossCheckFrida(swiftResult: swiftDetected)
        let finalDetected: Bool
        if !verdict.hmacValid {
            PMSSLogger.shared.error(
                "F7 Frida cross-check HMAC invalid — trusting native (native=\(verdict.nativeResult))",
                module: "AppShield"
            )
            AppShieldCrossCheckReporter.emitTampering(
                module: "FridaDetector",
                reason: "hmac_invalid"
            )
            finalDetected = verdict.nativeResult || swiftDetected
        } else if !verdict.agreed {
            PMSSLogger.shared.warning(
                "F7 Frida cross-check mismatch: swift=\(swiftDetected) native=\(verdict.nativeResult) — trusting native",
                module: "AppShield"
            )
            AppShieldCrossCheckReporter.emitTampering(
                module: "FridaDetector",
                reason: "swift_native_mismatch"
            )
            finalDetected = verdict.nativeResult
        } else {
            finalDetected = swiftDetected
        }

        return FridaDetectionResult(
            isDetected: finalDetected,
            triggeredSignals: signals
        )
    }

    // MARK: - Individual Checks

    /// Checks for Frida-related files on the filesystem.
    ///
    /// - Returns: `true` if any known Frida path exists.
    public func checkFridaFiles() -> Bool {
        let fileManager = FileManager.default
        for path in Self.fridaPaths {
            if fileManager.fileExists(atPath: path) {
                return true
            }
        }
        return false
    }

    /// Checks for the cynject binary on the filesystem.
    ///
    /// Cynject is Cydia Impactor's injection tool, commonly used alongside Frida.
    ///
    /// - Returns: `true` if cynject is found.
    public func checkCynject() -> Bool {
        let fileManager = FileManager.default
        for path in Self.cynjectPaths {
            if fileManager.fileExists(atPath: path) {
                return true
            }
        }
        return false
    }

    /// Scans loaded dylib images for Frida-related names.
    ///
    /// Iterates through all images loaded by the dynamic linker (`dyld`)
    /// and checks for patterns matching Frida agent or gadget libraries.
    ///
    /// - Returns: `true` if a Frida-related dylib is loaded.
    public func checkFridaDylibs() -> Bool {
        let imageCount = _dyld_image_count()
        for i in 0..<imageCount {
            guard let imageName = _dyld_get_image_name(i) else { continue }
            let name = String(cString: imageName).lowercased()
            for pattern in Self.fridaDylibPatterns {
                if name.contains(pattern.lowercased()) {
                    return true
                }
            }
        }
        return false
    }

    /// Checks if Frida's default TCP port (27042) is open.
    ///
    /// Attempts a blocking TCP connection to localhost on port 27042 with
    /// a short timeout. A successful connection indicates a Frida server
    /// is listening.
    ///
    /// - Returns: `true` if a connection to port 27042 succeeds.
    public func checkFridaPort() -> Bool {
        let sock = socket(AF_INET, SOCK_STREAM, 0)
        guard sock >= 0 else { return false }
        defer { close(sock) }

        // Set a short send/receive timeout so we don't block for long
        var timeout = timeval(tv_sec: 0, tv_usec: 200_000) // 200ms
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = Self.fridaDefaultPort.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        let result = withUnsafePointer(to: &addr) { addrPtr in
            addrPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
                connect(sock, sockaddrPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }

        return result == 0
    }

    /// Checks for Frida gadget embedded in the app bundle.
    ///
    /// Searches the main bundle's framework directory and resource
    /// paths for files matching Frida gadget naming patterns.
    ///
    /// - Returns: `true` if a Frida gadget is found in the bundle.
    public func checkFridaGadgetInBundle() -> Bool {
        guard let bundlePath = Bundle.main.bundlePath as String? else { return false }
        let fileManager = FileManager.default

        let searchPaths = [
            bundlePath,
            bundlePath + "/Frameworks",
            bundlePath + "/Frameworks/FridaGadget.framework"
        ]

        let gadgetPatterns = [
            "FridaGadget",
            "frida-gadget",
            "frida_gadget",
            "libfrida"
        ]

        for searchPath in searchPaths {
            guard let contents = try? fileManager.contentsOfDirectory(atPath: searchPath) else {
                continue
            }
            for item in contents {
                let lowercased = item.lowercased()
                for pattern in gadgetPatterns {
                    if lowercased.contains(pattern.lowercased()) {
                        return true
                    }
                }
            }
        }

        return false
    }

    /// Checks if Frida symbols are resolvable via the dynamic linker.
    ///
    /// Uses `dlopen` / `dlsym` to attempt resolution of known Frida
    /// exported symbols. Resolvable symbols indicate Frida code is loaded.
    ///
    /// - Returns: `true` if any Frida symbol is found.
    public func checkFridaSymbols() -> Bool {
        // Check in the global symbol namespace
        guard let handle = dlopen(nil, RTLD_NOW) else { return false }
        defer { dlclose(handle) }

        for symbol in Self.fridaSymbols {
            if dlsym(handle, symbol) != nil {
                return true
            }
        }

        return false
    }
}

