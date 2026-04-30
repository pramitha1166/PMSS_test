// PMSS - PayMedia Mobile Security Suite
// TamperDetector.swift - Binary tampering detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import MachO
#if canImport(Security)
import Security
#endif
#if canImport(CommonCrypto)
import CommonCrypto
#endif

/// Result of a binary tampering detection scan.
///
/// Contains the overall detection verdict and the specific signals
/// that triggered the detection.
public struct TamperDetectionResult: Sendable {
    /// Whether binary tampering was detected.
    public let isDetected: Bool

    /// The individual detection signals that were triggered.
    public let triggeredSignals: [Signal]

    /// Individual tamper detection signals.
    public enum Signal: String, Sendable, CaseIterable {
        /// The Mach-O header appears to be modified.
        case machOHeaderModified
        /// The __TEXT segment checksum does not match the expected value.
        case textSegmentChecksumMismatch
        /// Info.plist has been modified from its expected state.
        case infoPlistModified
        /// Files in the app bundle have been added, removed, or modified.
        case bundleFilesModified
        /// The LC_CODE_SIGNATURE load command is invalid or missing.
        case codeSignatureLoadCommandInvalid
    }
}

/// Detects binary tampering and modifications to the application bundle.
///
/// Binary tampering involves modifying the compiled application binary,
/// resources, or metadata to alter behavior, inject code, or remove
/// security protections.
///
/// Detection signals include:
///
/// 1. **Mach-O header integrity** - Validates the binary header structure.
/// 2. **__TEXT segment checksum** - Verifies the code segment has not been modified.
/// 3. **Info.plist validation** - Checks for unauthorized plist modifications.
/// 4. **Bundle file integrity** - Detects additions or modifications to the bundle.
/// 5. **LC_CODE_SIGNATURE** - Validates the code signature load command.
///
/// ## Thread Safety
///
/// `TamperDetector` is a `Sendable` struct with no mutable state.
public struct TamperDetector: Sendable {

    /// Shared detector instance.
    public static let shared = TamperDetector()

    // MARK: - Public API

    /// Runs all binary tampering detection checks.
    ///
    /// Each check is independent and runs regardless of prior results.
    ///
    /// - Returns: A ``TamperDetectionResult`` with the overall verdict and triggered signals.
    public func detect() -> TamperDetectionResult {
        var signals: [TamperDetectionResult.Signal] = []

        if checkMachOHeaderIntegrity() {
            signals.append(.machOHeaderModified)
        }

        if checkTextSegmentChecksum() {
            signals.append(.textSegmentChecksumMismatch)
        }

        if checkInfoPlistModified() {
            signals.append(.infoPlistModified)
        }

        if checkBundleFilesModified() {
            signals.append(.bundleFilesModified)
        }

        if checkCodeSignatureLoadCommand() {
            signals.append(.codeSignatureLoadCommandInvalid)
        }

        return TamperDetectionResult(
            isDetected: !signals.isEmpty,
            triggeredSignals: signals
        )
    }

    // MARK: - Individual Checks

    /// Validates the Mach-O header integrity of the main executable.
    ///
    /// Checks that the Mach-O magic number, CPU type, and file type
    /// are consistent with a valid iOS application binary.
    ///
    /// - Returns: `true` if the header appears to be modified.
    public func checkMachOHeaderIntegrity() -> Bool {
        guard let executablePath = Bundle.main.executablePath else {
            return true
        }

        guard let fileHandle = FileHandle(forReadingAtPath: executablePath) else {
            return true
        }
        defer { fileHandle.closeFile() }

        let headerData = fileHandle.readData(ofLength: MemoryLayout<mach_header_64>.size)
        guard headerData.count >= MemoryLayout<mach_header_64>.size else {
            return true
        }

        let header: mach_header_64 = headerData.withUnsafeBytes { bytes in
            bytes.load(as: mach_header_64.self)
        }

        // Validate magic number
        let validMagics: Set<UInt32> = [
            MH_MAGIC_64,  // 64-bit Mach-O
            MH_MAGIC,     // 32-bit Mach-O
            FAT_MAGIC,    // Universal binary (big-endian)
            FAT_CIGAM     // Universal binary (little-endian)
        ]

        if !validMagics.contains(header.magic) {
            return true
        }

        // For 64-bit Mach-O, validate CPU type
        if header.magic == MH_MAGIC_64 {
            // Must be ARM64 for iOS (or x86_64 for simulator)
            #if arch(arm64)
            if header.cputype != CPU_TYPE_ARM64 {
                return true
            }
            #elseif arch(x86_64)
            if header.cputype != CPU_TYPE_X86_64 {
                return true
            }
            #endif

            // File type should be MH_EXECUTE for the main binary
            if header.filetype != MH_EXECUTE {
                return true
            }
        }

        return false
    }

    /// Checks the __TEXT segment checksum for modifications.
    ///
    /// Computes a SHA-256 hash of the `__TEXT,__text` section (the main
    /// executable code) and compares it against a stored reference value.
    /// On first run, the reference is established and stored.
    ///
    /// - Returns: `true` if the checksum does not match the reference.
    public func checkTextSegmentChecksum() -> Bool {
        guard let executablePath = Bundle.main.executablePath else {
            return true
        }

        // Get the __TEXT segment info from the loaded Mach-O image
        guard let textSegmentData = readTextSegment(from: executablePath) else {
            // Unable to read the text segment; this is unusual
            return true
        }

        // Compute SHA-256 of the text segment
        let currentChecksum = sha256(data: textSegmentData)

        // Compare against stored reference
        let storedKey = "pmss.appshield.text_segment_checksum"
        if let storedChecksum = UserDefaults.standard.string(forKey: storedKey) {
            if storedChecksum != currentChecksum {
                return true
            }
        } else {
            // First run: store the reference checksum
            UserDefaults.standard.set(currentChecksum, forKey: storedKey)
        }

        return false
    }

    /// Checks if Info.plist has been modified.
    ///
    /// Computes a digest of key Info.plist values and compares against
    /// a stored reference. Modifications to critical fields like
    /// CFBundleIdentifier or CFBundleExecutable indicate tampering.
    ///
    /// - Returns: `true` if Info.plist modification is detected.
    public func checkInfoPlistModified() -> Bool {
        guard let infoPlistPath = Bundle.main.path(forResource: "Info", ofType: "plist") else {
            // Some apps embed info in the binary; not necessarily suspicious
            return false
        }

        guard let plistData = FileManager.default.contents(atPath: infoPlistPath) else {
            return true
        }

        let currentDigest = sha256(data: plistData)

        let storedKey = "pmss.appshield.infoplist_digest"
        if let storedDigest = UserDefaults.standard.string(forKey: storedKey) {
            if storedDigest != currentDigest {
                return true
            }
        } else {
            // First run: store the reference digest
            UserDefaults.standard.set(currentDigest, forKey: storedKey)
        }

        return false
    }

    /// Checks for modifications to the app bundle's file structure.
    ///
    /// Counts the files in key bundle directories and compares against
    /// stored references. Added or removed files indicate tampering.
    ///
    /// - Returns: `true` if bundle files have been modified.
    public func checkBundleFilesModified() -> Bool {
        let bundlePath = Bundle.main.bundlePath
        let fileManager = FileManager.default

        // Check for suspicious files at the root of the bundle
        let suspiciousExtensions = ["dylib", "deb", "cy", "pem"]
        if let contents = try? fileManager.contentsOfDirectory(atPath: bundlePath) {
            for item in contents {
                let ext = (item as NSString).pathExtension.lowercased()
                if suspiciousExtensions.contains(ext) {
                    return true
                }
            }
        }

        // Check if Frameworks directory has unexpected items
        let frameworksPath = bundlePath + "/Frameworks"
        if fileManager.fileExists(atPath: frameworksPath) {
            if let frameworks = try? fileManager.contentsOfDirectory(atPath: frameworksPath) {
                // Count frameworks and store reference
                let storedKey = "pmss.appshield.frameworks_count"
                let currentCount = frameworks.count
                let storedCount = UserDefaults.standard.integer(forKey: storedKey)

                if storedCount > 0 && currentCount != storedCount {
                    return true
                } else if storedCount == 0 {
                    UserDefaults.standard.set(currentCount, forKey: storedKey)
                }
            }
        }

        return false
    }

    /// Validates the LC_CODE_SIGNATURE load command in the Mach-O binary.
    ///
    /// Every properly signed iOS binary contains an LC_CODE_SIGNATURE
    /// load command. Its absence or invalidity indicates the binary
    /// has been modified or the code signature has been stripped.
    ///
    /// - Returns: `true` if the code signature load command is invalid or missing.
    public func checkCodeSignatureLoadCommand() -> Bool {
        #if !targetEnvironment(simulator)
        guard let executablePath = Bundle.main.executablePath else {
            return true
        }

        guard let fileHandle = FileHandle(forReadingAtPath: executablePath) else {
            return true
        }
        defer { fileHandle.closeFile() }

        // Read the Mach-O header
        let headerData = fileHandle.readData(ofLength: MemoryLayout<mach_header_64>.size)
        guard headerData.count >= MemoryLayout<mach_header_64>.size else {
            return true
        }

        let header: mach_header_64 = headerData.withUnsafeBytes { bytes in
            bytes.load(as: mach_header_64.self)
        }

        guard header.magic == MH_MAGIC_64 else {
            // Not a 64-bit binary; unusual for modern iOS
            return true
        }

        // Iterate through load commands to find LC_CODE_SIGNATURE
        var offset = MemoryLayout<mach_header_64>.size
        var foundCodeSignature = false

        for _ in 0..<header.ncmds {
            fileHandle.seek(toFileOffset: UInt64(offset))
            let cmdData = fileHandle.readData(ofLength: MemoryLayout<load_command>.size)
            guard cmdData.count >= MemoryLayout<load_command>.size else { break }

            let cmd: load_command = cmdData.withUnsafeBytes { bytes in
                bytes.load(as: load_command.self)
            }

            if cmd.cmd == LC_CODE_SIGNATURE {
                foundCodeSignature = true

                // Read the linkedit_data_command for size validation
                fileHandle.seek(toFileOffset: UInt64(offset))
                let sigCmdData = fileHandle.readData(
                    ofLength: MemoryLayout<linkedit_data_command>.size
                )

                if sigCmdData.count >= MemoryLayout<linkedit_data_command>.size {
                    let sigCmd: linkedit_data_command = sigCmdData.withUnsafeBytes { bytes in
                        bytes.load(as: linkedit_data_command.self)
                    }

                    // A valid code signature should have a non-zero size
                    if sigCmd.datasize == 0 {
                        return true
                    }
                }

                break
            }

            offset += Int(cmd.cmdsize)
        }

        // LC_CODE_SIGNATURE must be present in signed binaries
        return !foundCodeSignature
        #else
        // Simulator builds may not have standard code signatures
        return false
        #endif
    }

    // MARK: - Private Helpers

    /// Reads the __TEXT,__text section data from a Mach-O binary.
    ///
    /// - Parameter path: Path to the Mach-O executable.
    /// - Returns: The raw data of the __text section, or `nil` if not found.
    private func readTextSegment(from path: String) -> Data? {
        guard let fileHandle = FileHandle(forReadingAtPath: path) else {
            return nil
        }
        defer { fileHandle.closeFile() }

        // Read header
        let headerData = fileHandle.readData(ofLength: MemoryLayout<mach_header_64>.size)
        guard headerData.count >= MemoryLayout<mach_header_64>.size else {
            return nil
        }

        let header: mach_header_64 = headerData.withUnsafeBytes { bytes in
            bytes.load(as: mach_header_64.self)
        }

        guard header.magic == MH_MAGIC_64 else { return nil }

        // Iterate load commands to find __TEXT segment
        var offset = MemoryLayout<mach_header_64>.size

        for _ in 0..<header.ncmds {
            fileHandle.seek(toFileOffset: UInt64(offset))
            let cmdData = fileHandle.readData(ofLength: MemoryLayout<load_command>.size)
            guard cmdData.count >= MemoryLayout<load_command>.size else { return nil }

            let cmd: load_command = cmdData.withUnsafeBytes { bytes in
                bytes.load(as: load_command.self)
            }

            if cmd.cmd == LC_SEGMENT_64 {
                fileHandle.seek(toFileOffset: UInt64(offset))
                let segData = fileHandle.readData(
                    ofLength: MemoryLayout<segment_command_64>.size
                )
                guard segData.count >= MemoryLayout<segment_command_64>.size else {
                    return nil
                }

                let segment: segment_command_64 = segData.withUnsafeBytes { bytes in
                    bytes.load(as: segment_command_64.self)
                }

                let segName = withUnsafePointer(to: segment.segname) { ptr in
                    ptr.withMemoryRebound(to: CChar.self, capacity: 16) { charPtr in
                        String(cString: charPtr)
                    }
                }

                if segName == "__TEXT" {
                    // Read a portion of the text segment for checksumming
                    // We limit to 1MB to avoid excessive memory usage
                    let readSize = min(Int(segment.filesize), 1_048_576)
                    fileHandle.seek(toFileOffset: segment.fileoff)
                    let textData = fileHandle.readData(ofLength: readSize)
                    return textData.isEmpty ? nil : textData
                }
            }

            offset += Int(cmd.cmdsize)
        }

        return nil
    }

    /// Computes SHA-256 hash of data and returns it as a hex string.
    ///
    /// - Parameter data: The data to hash.
    /// - Returns: Lowercase hex-encoded SHA-256 digest.
    private func sha256(data: Data) -> String {
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes { bytes in
            _ = CC_SHA256(bytes.baseAddress, CC_LONG(data.count), &digest)
        }
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
