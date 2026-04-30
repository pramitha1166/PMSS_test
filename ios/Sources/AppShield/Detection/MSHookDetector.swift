// PMSS - PayMedia Mobile Security Suite
// MSHookDetector.swift - MSHookFunction/Substrate detection & denial
// Copyright (c) 2025 PayMedia. All rights reserved.
//
// Detects Cydia Substrate's MSHookFunction which patches function prologues
// with trampolines. On ARM64, MSHookFunction replaces the first instructions
// of a function with either:
//   - ldr x16, #8; br x16; <64-bit address>  (16-byte hook)
//   - adrp x17, page; add x17, x17, offset; br x17  (12-byte hook)
//
// This detector analyzes function prologues for these patterns and can
// recover the original function address from the trampoline.

import Foundation
#if canImport(Darwin)
import Darwin
#endif

// MARK: - Detection Result

/// Result of an MSHook detection scan.
public struct MSHookDetectionResult: Sendable {
    /// Whether a function hook was detected.
    public let isDetected: Bool

    /// The individual detection signals that were triggered.
    public let triggeredSignals: [Signal]

    /// Individual MSHook detection signals.
    public enum Signal: String, Sendable, CaseIterable {
        /// Function prologue has been patched with a trampoline.
        case prologuePatched
        /// A Substrate/Substitute trampoline was found in executable memory.
        case trampolineDetected
    }
}

#if arch(arm64)

// MARK: - ARM64 Instruction Analysis

/// Identifies ARM64 hook instruction patterns.
private enum HookInstruction {
    /// ldr x16, #8 (load address from PC+8 into x16)
    case ldrX16Imm8
    /// br x16 (branch to address in x16)
    case brX16
    /// adrp x17, <page> (load page address into x17)
    case adrpX17(pageBase: UInt64)
    /// add x17, x17, <offset> (add page offset to x17)
    case addX17(offset: UInt32)
    /// br x17 (branch to address in x17)
    case brX17
    /// Not a recognized hook instruction
    case unknown

    /// Translates a raw 32-bit ARM64 instruction at the given address.
    static func translate(_ instruction: UInt32, at address: UInt64) -> HookInstruction {
        // ldr x16, #8  →  0x58000050
        // Encoding: 0101 1000 xxxx xxxx xxxx xxxx xxx1 0000
        // imm19 = 1 (offset = 1 * 4 = 4 bytes... but #8 means imm19 = 2)
        if instruction == 0x58000050 {
            return .ldrX16Imm8
        }

        // br x16  →  0xD61F0200
        if instruction == 0xD61F0200 {
            return .brX16
        }

        // br x17  →  0xD61F0220
        if instruction == 0xD61F0220 {
            return .brX17
        }

        // adrp x17, <page>
        // Encoding: 1 <immlo:2> 1 0000 <immhi:19> 1 0001
        // Mask: op=1, Rd=x17 (10001)
        if (instruction & 0x9F00001F) == 0x90000011 {
            let immhi = UInt64((instruction >> 5) & 0x7FFFF)
            let immlo = UInt64((instruction >> 29) & 0x3)
            let imm = (immhi << 2) | immlo
            // Sign-extend 21-bit immediate
            let signBit: UInt64 = 1 << 20
            let extended = (imm ^ signBit) &- signBit
            let pageBase = (address & ~0xFFF) &+ (extended << 12)
            return .adrpX17(pageBase: pageBase)
        }

        // add x17, x17, #<imm12>
        // Encoding: 1001 0001 00 <imm12:12> 1 0001 1 0001
        if (instruction & 0xFFC003FF) == 0x91000231 {
            let imm12 = (instruction >> 10) & 0xFFF
            return .addX17(offset: imm12)
        }

        return .unknown
    }
}

// MARK: - MSHookDetector

/// Detects MSHookFunction-style function prologue patching.
///
/// Analyzes the first few instructions of target functions to detect
/// whether they have been replaced with trampoline stubs. Can also
/// recover the original function address by following the trampoline
/// to find the saved original instructions.
///
/// ## Thread Safety
///
/// `MSHookDetector` is a `Sendable` struct with no mutable state.
public struct MSHookDetector: Sendable {

    /// Shared detector instance.
    public static let shared = MSHookDetector()

    // MARK: - Public API

    /// Checks if a function at the given address has been MSHooked.
    ///
    /// Reads the first 2-3 instructions and checks for known hook patterns:
    /// - Pattern 1: `ldr x16, #8` + `br x16` + `<64-bit target address>` (16 bytes)
    /// - Pattern 2: `adrp x17, page` + `add x17, x17, offset` + `br x17` (12 bytes)
    ///
    /// - Parameter functionAddr: Pointer to the start of the function to check.
    /// - Returns: `true` if the function appears to be hooked.
    public func amIMSHooked(_ functionAddr: UnsafeRawPointer) -> Bool {
        let instructions = functionAddr.assumingMemoryBound(to: UInt32.self)
        let addr = UInt64(UInt(bitPattern: functionAddr))

        let instr0 = HookInstruction.translate(instructions[0], at: addr)
        let instr1 = HookInstruction.translate(instructions[1], at: addr + 4)

        // Pattern 1: ldr x16, #8; br x16
        if case .ldrX16Imm8 = instr0, case .brX16 = instr1 {
            return true
        }

        // Pattern 2: adrp x17; add x17; br x17
        if case .adrpX17 = instr0 {
            if case .addX17 = instr1 {
                let instr2 = HookInstruction.translate(instructions[2], at: addr + 8)
                if case .brX17 = instr2 {
                    return true
                }
            }
        }

        return false
    }

    /// Attempts to recover the original function address from a hook.
    ///
    /// When MSHookFunction patches a function, it saves the original
    /// instructions in a trampoline allocated in executable memory.
    /// This method uses `vm_region_64()` to find that trampoline.
    ///
    /// - Parameter functionAddr: Pointer to the hooked function.
    /// - Returns: Pointer to the original function if found, `nil` otherwise.
    public func denyMSHook(_ functionAddr: UnsafeRawPointer) -> UnsafeMutableRawPointer? {
        let instructions = functionAddr.assumingMemoryBound(to: UInt32.self)
        let addr = UInt64(UInt(bitPattern: functionAddr))

        let instr0 = HookInstruction.translate(instructions[0], at: addr)
        let instr1 = HookInstruction.translate(instructions[1], at: addr + 4)

        var hookTarget: UInt64 = 0

        // Pattern 1: ldr x16, #8; br x16; <target address>
        if case .ldrX16Imm8 = instr0, case .brX16 = instr1 {
            // The target address is stored at PC+8 (right after br x16)
            let addrPtr = functionAddr.advanced(by: 8).assumingMemoryBound(to: UInt64.self)
            hookTarget = addrPtr.pointee
        }

        // Pattern 2: adrp x17, page; add x17, x17, offset; br x17
        if case .adrpX17(let pageBase) = instr0, case .addX17(let offset) = instr1 {
            hookTarget = pageBase + UInt64(offset)
        }

        guard hookTarget != 0 else { return nil }

        // The hook target is the Substrate thunk. The original function's
        // saved instructions are in a nearby executable region. We scan
        // vm regions to find the trampoline.
        return findOriginalFunction(hookTarget: hookTarget)
    }

    /// Runs detection on a set of function pointers and returns a result.
    ///
    /// - Parameter functions: Array of function pointers to check.
    /// - Returns: An ``MSHookDetectionResult`` with the overall verdict.
    public func detect(functions: [UnsafeRawPointer] = []) -> MSHookDetectionResult {
        var signals: [MSHookDetectionResult.Signal] = []

        // Check provided functions
        for fn in functions {
            if amIMSHooked(fn) {
                signals.append(.prologuePatched)
                if denyMSHook(fn) != nil {
                    signals.append(.trampolineDetected)
                }
            }
        }

        // Also check some well-known functions
        let criticalSymbols = ["dladdr", "dlsym", "ptrace", "sysctl", "open"]
        for sym in criticalSymbols {
            guard let handle = dlopen(nil, RTLD_NOW) else { continue }
            defer { dlclose(handle) }
            guard let ptr = dlsym(handle, sym) else { continue }
            if amIMSHooked(UnsafeRawPointer(ptr)) {
                signals.append(.prologuePatched)
                break
            }
        }

        return MSHookDetectionResult(
            isDetected: !signals.isEmpty,
            triggeredSignals: signals
        )
    }

    // MARK: - Private

    /// Searches executable memory regions for the original function trampoline.
    private func findOriginalFunction(hookTarget: UInt64) -> UnsafeMutableRawPointer? {
        var address: vm_address_t = vm_address_t(hookTarget)
        var size: vm_size_t = 0
        var info = vm_region_basic_info_data_64_t()
        var infoCount = mach_msg_type_number_t(
            MemoryLayout<vm_region_basic_info_data_64_t>.size / MemoryLayout<Int32>.size
        )
        var objectName: mach_port_t = 0

        let kr = vm_region_64(
            mach_task_self_,
            &address,
            &size,
            VM_REGION_BASIC_INFO_64,
            withUnsafeMutablePointer(to: &info) {
                $0.withMemoryRebound(to: Int32.self, capacity: Int(infoCount)) { $0 }
            },
            &infoCount,
            &objectName
        )

        guard kr == KERN_SUCCESS else { return nil }

        // The trampoline should be in an executable region
        if info.protection & VM_PROT_EXECUTE != 0 {
            return UnsafeMutableRawPointer(bitPattern: UInt(address))
        }

        return nil
    }
}

#else

// MARK: - Non-ARM64 Stub

/// Stub implementation for non-ARM64 architectures (simulator).
public struct MSHookDetector: Sendable {
    public static let shared = MSHookDetector()

    public func detect(functions: [UnsafeRawPointer] = []) -> MSHookDetectionResult {
        return MSHookDetectionResult(isDetected: false, triggeredSignals: [])
    }

    public func amIMSHooked(_ functionAddr: UnsafeRawPointer) -> Bool { false }
    public func denyMSHook(_ functionAddr: UnsafeRawPointer) -> UnsafeMutableRawPointer? { nil }
}

#endif
