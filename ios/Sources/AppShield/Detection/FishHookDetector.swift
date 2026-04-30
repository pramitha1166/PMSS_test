// PMSS - PayMedia Mobile Security Suite
// FishHookDetector.swift - Fishhook-style symbol rebinding detection & denial
// Copyright (c) 2025 PayMedia. All rights reserved.
//
// Detects and remediates Facebook's fishhook technique which rebinds C function
// symbols at runtime by modifying lazy/non-lazy symbol pointers in the Mach-O
// __DATA segment. Attackers use this to intercept dladdr, open, stat, etc.
//
// Based on Mach-O binary parsing of bind opcodes and export tries.
// ARM64 only — requires direct memory access to the running binary.

import Foundation
#if canImport(MachO)
import MachO
#endif

// MARK: - Detection Result

/// Result of a fishhook detection scan.
public struct FishHookDetectionResult: Sendable {
    /// Whether a symbol hook was detected.
    public let isDetected: Bool

    /// The individual detection signals that were triggered.
    public let triggeredSignals: [Signal]

    /// Individual fishhook detection signals.
    public enum Signal: String, Sendable, CaseIterable {
        /// A lazy-bound symbol pointer has been modified.
        case lazyBindModified
        /// A non-lazy-bound symbol has been hooked.
        case symbolHooked
        /// A hooked symbol was successfully restored.
        case hookRemediated
    }
}

#if arch(arm64)

// MARK: - ULEB128 / SLEB128 Decoding

/// Reads an unsigned LEB128 value from a byte pointer, advancing the pointer.
private func readUleb128(ptr: inout UnsafePointer<UInt8>, end: UnsafePointer<UInt8>) -> UInt64 {
    var result: UInt64 = 0
    var bit: UInt64 = 0
    var byte: UInt8
    repeat {
        guard ptr < end else { return 0 }
        byte = ptr.pointee
        ptr = ptr.advanced(by: 1)
        result |= UInt64(byte & 0x7F) << bit
        bit += 7
    } while byte & 0x80 != 0
    return result
}

/// Reads a signed LEB128 value from a byte pointer, advancing the pointer.
private func readSleb128(ptr: inout UnsafePointer<UInt8>, end: UnsafePointer<UInt8>) -> Int64 {
    var result: Int64 = 0
    var bit: UInt64 = 0
    var byte: UInt8
    repeat {
        guard ptr < end else { return 0 }
        byte = ptr.pointee
        ptr = ptr.advanced(by: 1)
        result |= Int64(byte & 0x7F) << bit
        bit += 7
    } while byte & 0x80 != 0
    if bit < 64, (byte & 0x40) != 0 {
        result |= -(1 << Int64(bit))
    }
    return result
}

// MARK: - Symbol Lookup

/// Finds symbol pointers in the Mach-O binary for a given symbol name.
///
/// Parses the lazy and non-lazy bind info opcodes in the __LINKEDIT segment
/// to locate where a symbol's address is stored in the __DATA segment.
private final class SymbolLookup {

    let symbolName: String
    private let header: UnsafePointer<mach_header_64>
    private let slide: Int

    init(symbolName: String, header: UnsafePointer<mach_header_64>, slide: Int) {
        self.symbolName = symbolName
        self.header = header
        self.slide = slide
    }

    /// Finds the address of the symbol pointer in lazy bind info.
    func findLazyBindPointer() -> UnsafeMutablePointer<UnsafeMutableRawPointer?>? {
        guard let dyldInfo = findDyldInfoCommand() else { return nil }
        guard dyldInfo.pointee.lazy_bind_size > 0 else { return nil }

        let linkeditBase = findLinkeditBase()
        guard linkeditBase != nil else { return nil }

        let lazyBindStart = linkeditBase!.advanced(by: Int(dyldInfo.pointee.lazy_bind_off))
        let lazyBindEnd = lazyBindStart.advanced(by: Int(dyldInfo.pointee.lazy_bind_size))

        return scanBindOpcodes(
            start: lazyBindStart.assumingMemoryBound(to: UInt8.self),
            end: lazyBindEnd.assumingMemoryBound(to: UInt8.self)
        )
    }

    /// Finds the address of the symbol pointer in non-lazy bind info.
    func findNonLazyBindPointer() -> UnsafeMutablePointer<UnsafeMutableRawPointer?>? {
        guard let dyldInfo = findDyldInfoCommand() else { return nil }
        guard dyldInfo.pointee.bind_size > 0 else { return nil }

        let linkeditBase = findLinkeditBase()
        guard linkeditBase != nil else { return nil }

        let bindStart = linkeditBase!.advanced(by: Int(dyldInfo.pointee.bind_off))
        let bindEnd = bindStart.advanced(by: Int(dyldInfo.pointee.bind_size))

        return scanBindOpcodes(
            start: bindStart.assumingMemoryBound(to: UInt8.self),
            end: bindEnd.assumingMemoryBound(to: UInt8.self)
        )
    }

    /// Resolves the original address of an exported symbol from a dylib.
    func findExportedSymbol(in imageName: String) -> UnsafeMutableRawPointer? {
        for i in 0..<_dyld_image_count() {
            guard let name = _dyld_get_image_name(i) else { continue }
            let path = String(cString: name)
            guard path.contains(imageName) else { continue }

            guard let imageHeader = _dyld_get_image_header(i) else { continue }
            let imageSlide = _dyld_get_image_vmaddr_slide(i)

            let header64 = UnsafeRawPointer(imageHeader)
                .assumingMemoryBound(to: mach_header_64.self)

            // Walk load commands to find LC_DYLD_INFO or LC_DYLD_INFO_ONLY
            var cmdPtr = UnsafeRawPointer(header64).advanced(by: MemoryLayout<mach_header_64>.size)
            for _ in 0..<header64.pointee.ncmds {
                let cmd = cmdPtr.assumingMemoryBound(to: load_command.self)
                if cmd.pointee.cmd == LC_DYLD_INFO || cmd.pointee.cmd == LC_DYLD_INFO_ONLY {
                    let dyldInfo = cmdPtr.assumingMemoryBound(to: dyld_info_command.self)
                    if dyldInfo.pointee.export_size > 0 {
                        // Find linkedit base for this image
                        if let base = findLinkeditBaseForImage(header64) {
                            let exportStart = base.advanced(by: Int(dyldInfo.pointee.export_off))
                            let exportSize = Int(dyldInfo.pointee.export_size)
                            return walkExportTrie(
                                start: exportStart.assumingMemoryBound(to: UInt8.self),
                                size: exportSize,
                                symbol: "_" + symbolName,
                                imageBase: UnsafeMutableRawPointer(mutating: imageHeader),
                                slide: imageSlide
                            )
                        }
                    }
                }
                cmdPtr = cmdPtr.advanced(by: Int(cmd.pointee.cmdsize))
            }
        }
        return nil
    }

    // MARK: - Private Helpers

    private func findDyldInfoCommand() -> UnsafePointer<dyld_info_command>? {
        var cmdPtr = UnsafeRawPointer(header).advanced(by: MemoryLayout<mach_header_64>.size)
        for _ in 0..<header.pointee.ncmds {
            let cmd = cmdPtr.assumingMemoryBound(to: load_command.self)
            if cmd.pointee.cmd == LC_DYLD_INFO || cmd.pointee.cmd == LC_DYLD_INFO_ONLY {
                return cmdPtr.assumingMemoryBound(to: dyld_info_command.self)
            }
            cmdPtr = cmdPtr.advanced(by: Int(cmd.pointee.cmdsize))
        }
        return nil
    }

    private func findLinkeditBase() -> UnsafeRawPointer? {
        return findLinkeditBaseForImage(header)
    }

    private func findLinkeditBaseForImage(_ hdr: UnsafePointer<mach_header_64>) -> UnsafeRawPointer? {
        var cmdPtr = UnsafeRawPointer(hdr).advanced(by: MemoryLayout<mach_header_64>.size)
        var linkeditSegment: UnsafePointer<segment_command_64>?

        for _ in 0..<hdr.pointee.ncmds {
            let cmd = cmdPtr.assumingMemoryBound(to: load_command.self)
            if cmd.pointee.cmd == LC_SEGMENT_64 {
                let seg = cmdPtr.assumingMemoryBound(to: segment_command_64.self)
                let name = withUnsafePointer(to: seg.pointee.segname) { ptr in
                    ptr.withMemoryRebound(to: CChar.self, capacity: 16) { String(cString: $0) }
                }
                if name == "__LINKEDIT" {
                    linkeditSegment = seg
                    break
                }
            }
            cmdPtr = cmdPtr.advanced(by: Int(cmd.pointee.cmdsize))
        }

        guard let linkedit = linkeditSegment else { return nil }
        let imgSlide = _dyld_get_image_vmaddr_slide(0) // main image
        return UnsafeRawPointer(bitPattern: UInt(linkedit.pointee.vmaddr) &+ UInt(imgSlide) &- UInt(linkedit.pointee.fileoff))
    }

    /// Scans bind opcodes to find the pointer for our target symbol.
    private func scanBindOpcodes(
        start: UnsafePointer<UInt8>,
        end: UnsafePointer<UInt8>
    ) -> UnsafeMutablePointer<UnsafeMutableRawPointer?>? {
        var ptr = start
        var segmentIndex: Int32 = 0
        var segmentOffset: UInt64 = 0
        var currentSymbolName: String = ""
        let targetName = "_" + symbolName

        // Walk the DATA segments to build segment addresses
        let segmentAddresses = buildSegmentAddresses()

        while ptr < end {
            let opcode = ptr.pointee & 0xF0
            let immediate = ptr.pointee & 0x0F
            ptr = ptr.advanced(by: 1)

            switch opcode {
            case 0x00: // BIND_OPCODE_DONE
                break
            case 0x10: // BIND_OPCODE_SET_DYLIB_ORDINAL_IMM
                break
            case 0x20: // BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB
                _ = readUleb128(ptr: &ptr, end: end)
            case 0x30: // BIND_OPCODE_SET_DYLIB_SPECIAL_IMM
                break
            case 0x40: // BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM
                let nameStart = ptr
                while ptr < end && ptr.pointee != 0 { ptr = ptr.advanced(by: 1) }
                if ptr < end { ptr = ptr.advanced(by: 1) }
                let length = nameStart.distance(to: ptr) - 1
                if length > 0 {
                    currentSymbolName = String(
                        bytes: UnsafeBufferPointer(start: nameStart, count: length),
                        encoding: .utf8
                    ) ?? ""
                }
            case 0x50: // BIND_OPCODE_SET_TYPE_IMM
                break
            case 0x60: // BIND_OPCODE_SET_ADDEND_SLEB
                _ = readSleb128(ptr: &ptr, end: end)
            case 0x70: // BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB
                segmentIndex = Int32(immediate)
                segmentOffset = readUleb128(ptr: &ptr, end: end)
            case 0x80: // BIND_OPCODE_ADD_ADDR_ULEB
                segmentOffset &+= readUleb128(ptr: &ptr, end: end)
            case 0x90: // BIND_OPCODE_DO_BIND
                if currentSymbolName == targetName,
                   let segAddr = segmentAddresses[Int(segmentIndex)] {
                    let ptrAddr = segAddr + Int(segmentOffset)
                    return UnsafeMutablePointer<UnsafeMutableRawPointer?>(
                        bitPattern: ptrAddr
                    )
                }
                segmentOffset += UInt64(MemoryLayout<UnsafeRawPointer>.size)
            case 0xA0: // BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB
                if currentSymbolName == targetName,
                   let segAddr = segmentAddresses[Int(segmentIndex)] {
                    let ptrAddr = segAddr + Int(segmentOffset)
                    return UnsafeMutablePointer<UnsafeMutableRawPointer?>(
                        bitPattern: ptrAddr
                    )
                }
                segmentOffset += UInt64(MemoryLayout<UnsafeRawPointer>.size)
                    + readUleb128(ptr: &ptr, end: end)
            case 0xB0: // BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED
                if currentSymbolName == targetName,
                   let segAddr = segmentAddresses[Int(segmentIndex)] {
                    let ptrAddr = segAddr + Int(segmentOffset)
                    return UnsafeMutablePointer<UnsafeMutableRawPointer?>(
                        bitPattern: ptrAddr
                    )
                }
                segmentOffset += UInt64(MemoryLayout<UnsafeRawPointer>.size)
                    * (1 + UInt64(immediate))
            case 0xC0: // BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB
                let count = readUleb128(ptr: &ptr, end: end)
                let skip = readUleb128(ptr: &ptr, end: end)
                for _ in 0..<count {
                    if currentSymbolName == targetName,
                       let segAddr = segmentAddresses[Int(segmentIndex)] {
                        let ptrAddr = segAddr + Int(segmentOffset)
                        return UnsafeMutablePointer<UnsafeMutableRawPointer?>(
                            bitPattern: ptrAddr
                        )
                    }
                    segmentOffset += UInt64(MemoryLayout<UnsafeRawPointer>.size) + skip
                }
            default:
                break
            }
        }
        return nil
    }

    /// Builds a map of segment index → runtime virtual address.
    private func buildSegmentAddresses() -> [Int: Int] {
        var result: [Int: Int] = [:]
        var cmdPtr = UnsafeRawPointer(header).advanced(by: MemoryLayout<mach_header_64>.size)
        var segIndex = 0

        for _ in 0..<header.pointee.ncmds {
            let cmd = cmdPtr.assumingMemoryBound(to: load_command.self)
            if cmd.pointee.cmd == LC_SEGMENT_64 {
                let seg = cmdPtr.assumingMemoryBound(to: segment_command_64.self)
                result[segIndex] = Int(seg.pointee.vmaddr) + slide
                segIndex += 1
            }
            cmdPtr = cmdPtr.advanced(by: Int(cmd.pointee.cmdsize))
        }
        return result
    }

    /// Walks the export trie to find a symbol's address.
    private func walkExportTrie(
        start: UnsafePointer<UInt8>,
        size: Int,
        symbol: String,
        imageBase: UnsafeMutableRawPointer,
        slide: Int
    ) -> UnsafeMutableRawPointer? {
        let end = start.advanced(by: size)
        let symbolBytes = Array(symbol.utf8)
        var node = start
        var symbolIndex = 0

        while node < end {
            var p = node
            let terminalSize = readUleb128(ptr: &p, end: end)

            if terminalSize != 0 && symbolIndex == symbolBytes.count {
                // Found the symbol
                let flags = readUleb128(ptr: &p, end: end)
                if flags & 0x08 != 0 { // EXPORT_SYMBOL_FLAGS_REEXPORT
                    return nil // Re-exported, not resolved here
                }
                let offset = readUleb128(ptr: &p, end: end)
                return imageBase.advanced(by: Int(offset))
            }

            // Skip terminal info
            if terminalSize != 0 {
                p = p.advanced(by: Int(terminalSize))
            }

            // Read children
            guard p < end else { return nil }
            let childCount = p.pointee
            p = p.advanced(by: 1)

            var found = false
            for _ in 0..<childCount {
                // Read edge label
                let edgeStart = p
                while p < end && p.pointee != 0 { p = p.advanced(by: 1) }
                guard p < end else { return nil }
                let edgeLen = edgeStart.distance(to: p)
                p = p.advanced(by: 1) // skip null terminator

                // Check if edge matches
                let edgeBytes = UnsafeBufferPointer(start: edgeStart, count: edgeLen)
                var matches = true
                if symbolIndex + edgeLen <= symbolBytes.count {
                    for j in 0..<edgeLen {
                        if edgeBytes[j] != symbolBytes[symbolIndex + j] {
                            matches = false
                            break
                        }
                    }
                } else {
                    matches = false
                }

                let nodeOffset = readUleb128(ptr: &p, end: end)

                if matches {
                    symbolIndex += edgeLen
                    node = start.advanced(by: Int(nodeOffset))
                    found = true
                    break
                }
            }

            if !found { return nil }
        }
        return nil
    }
}

// MARK: - FishHookDetector

/// Detects fishhook-style symbol rebinding in the running process.
///
/// Fishhook works by modifying lazy and non-lazy symbol pointers in the
/// Mach-O __DATA segment. This detector parses the bind opcodes to find
/// where a symbol's pointer is stored and checks if it has been redirected.
///
/// ## Detection
///
/// Call ``detect(symbols:)`` with a list of critical symbols to check.
/// The detector verifies that each symbol still points to its original
/// implementation in the expected system framework.
///
/// ## Remediation
///
/// Call ``denyFishHook(_:from:)`` to restore a hooked symbol to its original
/// implementation by re-resolving it from the source dylib.
///
/// ## Thread Safety
///
/// `FishHookDetector` is a `Sendable` struct with no mutable state.
public struct FishHookDetector: Sendable {

    /// Shared detector instance.
    public static let shared = FishHookDetector()

    /// Critical symbols to check by default.
    private static let criticalSymbols: [(name: String, dylib: String)] = [
        ("dladdr", "libdyld.dylib"),
        ("dlsym", "libdyld.dylib"),
        ("open", "libsystem_kernel.dylib"),
        ("stat", "libsystem_kernel.dylib"),
        ("access", "libsystem_kernel.dylib"),
        ("sysctl", "libsystem_c.dylib"),
        ("ptrace", "libsystem_kernel.dylib"),
        ("getenv", "libsystem_c.dylib"),
    ]

    // MARK: - Public API

    /// Runs fishhook detection on critical system symbols.
    ///
    /// Checks whether commonly targeted symbols (dladdr, dlsym, open, stat,
    /// ptrace, etc.) have been rebound to a different address.
    ///
    /// - Returns: A ``FishHookDetectionResult`` with the overall verdict and triggered signals.
    public func detect() -> FishHookDetectionResult {
        return detect(symbols: Self.criticalSymbols)
    }

    /// Runs fishhook detection on the specified symbols.
    ///
    /// - Parameter symbols: Array of (symbolName, expectedDylib) tuples.
    /// - Returns: A ``FishHookDetectionResult``.
    public func detect(symbols: [(name: String, dylib: String)]) -> FishHookDetectionResult {
        var signals: [FishHookDetectionResult.Signal] = []

        guard let header = _dyld_get_image_header(0) else {
            return FishHookDetectionResult(isDetected: false, triggeredSignals: [])
        }
        let header64 = UnsafeRawPointer(header).assumingMemoryBound(to: mach_header_64.self)
        let slide = _dyld_get_image_vmaddr_slide(0)

        for (symbolName, expectedDylib) in symbols {
            let lookup = SymbolLookup(
                symbolName: symbolName,
                header: header64,
                slide: Int(slide)
            )

            // Check lazy bind pointer
            if let lazyPtr = lookup.findLazyBindPointer() {
                if isHooked(symbolPointer: lazyPtr, expectedDylib: expectedDylib) {
                    signals.append(.lazyBindModified)
                }
            }

            // Check non-lazy bind pointer
            if let nonLazyPtr = lookup.findNonLazyBindPointer() {
                if isHooked(symbolPointer: nonLazyPtr, expectedDylib: expectedDylib) {
                    signals.append(.symbolHooked)
                }
            }
        }

        return FishHookDetectionResult(
            isDetected: !signals.isEmpty,
            triggeredSignals: signals
        )
    }

    /// Restores a hooked symbol to its original implementation.
    ///
    /// Looks up the original symbol address in the specified dylib and
    /// writes it back to the symbol pointer in the __DATA segment.
    ///
    /// - Parameters:
    ///   - symbolName: The name of the symbol to restore.
    ///   - dylib: The dylib that contains the original implementation.
    /// - Returns: `true` if the symbol was successfully restored.
    @discardableResult
    public func denyFishHook(_ symbolName: String, from dylib: String) -> Bool {
        guard let header = _dyld_get_image_header(0) else { return false }
        let header64 = UnsafeRawPointer(header).assumingMemoryBound(to: mach_header_64.self)
        let slide = _dyld_get_image_vmaddr_slide(0)

        let lookup = SymbolLookup(symbolName: symbolName, header: header64, slide: Int(slide))

        // Find the original address from the source dylib
        guard let originalAddr = lookup.findExportedSymbol(in: dylib) else { return false }

        var restored = false

        // Restore lazy bind pointer
        if let lazyPtr = lookup.findLazyBindPointer() {
            lazyPtr.pointee = originalAddr
            restored = true
        }

        // Restore non-lazy bind pointer
        if let nonLazyPtr = lookup.findNonLazyBindPointer() {
            nonLazyPtr.pointee = originalAddr
            restored = true
        }

        return restored
    }

    /// Restores all critical symbols to their original implementations.
    public func denyAllFishHooks() {
        for (name, dylib) in Self.criticalSymbols {
            denyFishHook(name, from: dylib)
        }
    }

    // MARK: - Private

    /// Checks if a symbol pointer has been redirected away from its expected dylib.
    private func isHooked(
        symbolPointer: UnsafeMutablePointer<UnsafeMutableRawPointer?>,
        expectedDylib: String
    ) -> Bool {
        guard let currentAddr = symbolPointer.pointee else { return false }

        var info = Dl_info()
        guard dladdr(currentAddr, &info) != 0 else { return true }
        guard let fname = info.dli_fname else { return true }

        let path = String(cString: fname)

        // If the symbol resolves to a system framework path, it's not hooked
        if path.contains("/usr/lib/") || path.contains("/System/Library/") {
            return false
        }

        // If it resolves to the expected dylib, it's not hooked
        if path.contains(expectedDylib) {
            return false
        }

        // Symbol points somewhere unexpected — likely hooked
        return true
    }
}

#else

// MARK: - Non-ARM64 Stub

/// Stub implementation for non-ARM64 architectures (simulator).
public struct FishHookDetector: Sendable {
    public static let shared = FishHookDetector()

    public func detect() -> FishHookDetectionResult {
        return FishHookDetectionResult(isDetected: false, triggeredSignals: [])
    }

    public func detect(symbols: [(name: String, dylib: String)]) -> FishHookDetectionResult {
        return FishHookDetectionResult(isDetected: false, triggeredSignals: [])
    }

    @discardableResult
    public func denyFishHook(_ symbolName: String, from dylib: String) -> Bool {
        return false
    }

    public func denyAllFishHooks() {}
}

#endif
