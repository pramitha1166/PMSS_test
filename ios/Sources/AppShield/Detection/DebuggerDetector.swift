// PMSS - PayMedia Mobile Security Suite
// DebuggerDetector.swift - Debugger attachment detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// Result of a debugger detection scan.
///
/// Contains the overall detection verdict and the specific signals
/// that triggered the detection.
public struct DebuggerDetectionResult: Sendable {
    /// Whether a debugger was detected.
    public let isDetected: Bool

    /// The individual detection signals that were triggered.
    public let triggeredSignals: [Signal]

    /// Individual debugger detection signals.
    public enum Signal: String, Sendable, CaseIterable {
        /// The P_TRACED flag is set in the process info (sysctl check).
        case pTracedFlagSet
        /// ptrace PT_DENY_ATTACH was denied, indicating a debugger blocked it.
        case ptraceDenyFailed
        /// The parent process is a known debugger (LLDB, GDB).
        case debuggerParentProcess
        /// The parent process ID suggests a debugger launch.
        case suspiciousParentPid
        /// Environment variables indicate a debugger context.
        case debuggerEnvironment
        /// A software breakpoint was detected at a function address.
        case breakpointDetected
        /// A hardware watchpoint is set on a memory address.
        case watchpointDetected
    }
}

/// Detects debugger attachment to the current process.
///
/// Uses multiple independent signals to identify whether a debugger
/// (LLDB, GDB, or similar) is attached or is attempting to attach:
///
/// 1. **sysctl P_TRACED** - Checks the kernel process info for the trace flag.
/// 2. **ptrace PT_DENY_ATTACH** - Attempts to deny debugger attachment.
/// 3. **Parent process inspection** - Checks if the parent is a known debugger.
/// 4. **getppid() heuristics** - Checks for suspicious parent PIDs.
/// 5. **Environment variable checks** - Detects debugger-specific env vars.
///
/// ## Anti-Debug via PT_DENY_ATTACH
///
/// The ``denyDebuggerAttachment()`` method calls `ptrace(PT_DENY_ATTACH, ...)`
/// which instructs the kernel to prevent future debugger attachments. This is
/// a proactive defense; calling it does not indicate a debugger is present.
///
/// ## Thread Safety
///
/// `DebuggerDetector` is a `Sendable` struct with no mutable state.
public struct DebuggerDetector: Sendable {

    /// Shared detector instance.
    public static let shared = DebuggerDetector()

    // MARK: - Constants

    /// ptrace request to deny debugger attachment.
    /// The value is 31 on Darwin platforms.
    private static let PT_DENY_ATTACH: CInt = 31

    /// Known debugger process names.
    private static let debuggerProcessNames: Set<String> = [
        "lldb",
        "debugserver",
        "gdb",
        "dtrace"
    ]

    /// Environment variables set by debugger contexts.
    private static let debuggerEnvVars: [String] = [
        "DYLD_INSERT_LIBRARIES",
        "_MSSafeMode",
        "NSZombieEnabled"
    ]

    // MARK: - Public API

    /// Runs all debugger detection checks and returns a combined result.
    ///
    /// Each check is independent and runs regardless of prior results.
    ///
    /// - Returns: A ``DebuggerDetectionResult`` with the overall verdict and triggered signals.
    public func detect() -> DebuggerDetectionResult {
        var signals: [DebuggerDetectionResult.Signal] = []

        if checkSysctlTraced() {
            signals.append(.pTracedFlagSet)
        }

        if checkParentProcess() {
            signals.append(.debuggerParentProcess)
        }

        if checkSuspiciousParentPid() {
            signals.append(.suspiciousParentPid)
        }

        if checkDebuggerEnvironment() {
            signals.append(.debuggerEnvironment)
        }

        #if arch(arm64)
        if checkWatchpoints() {
            signals.append(.watchpointDetected)
        }
        #endif

        return DebuggerDetectionResult(
            isDetected: !signals.isEmpty,
            triggeredSignals: signals
        )
    }

    /// Attempts to deny future debugger attachment via ptrace.
    ///
    /// Calls `ptrace(PT_DENY_ATTACH, ...)` to instruct the kernel to
    /// prevent debugger attachment. This is a proactive defense measure.
    ///
    /// - Returns: `true` if the call succeeded (no debugger interference).
    @discardableResult
    public func denyDebuggerAttachment() -> Bool {
        // Resolve ptrace dynamically to avoid static analysis detection
        typealias PtraceType = @convention(c) (CInt, pid_t, CInt, CInt) -> CInt
        guard let handle = dlopen(nil, RTLD_NOW) else { return false }
        defer { dlclose(handle) }

        guard let sym = dlsym(handle, "ptrace") else { return false }
        let ptrace_ptr = unsafeBitCast(sym, to: PtraceType.self)

        let result = ptrace_ptr(Self.PT_DENY_ATTACH, 0, 0, 0)
        return result == 0
    }

    // MARK: - Individual Checks

    /// Checks if the P_TRACED flag is set using sysctl.
    ///
    /// Queries the kernel for process info and examines the `kp_proc.p_flag`
    /// field for the `P_TRACED` bit, which indicates a debugger is attached.
    ///
    /// - Returns: `true` if the P_TRACED flag is set.
    public func checkSysctlTraced() -> Bool {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]

        let result = sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0)
        guard result == 0 else { return false }

        // P_TRACED is defined as 0x00000800 in sys/proc.h
        let P_TRACED: Int32 = 0x00000800
        return (info.kp_proc.p_flag & P_TRACED) != 0
    }

    /// Checks if the parent process is a known debugger.
    ///
    /// Retrieves the parent process info via sysctl and checks whether
    /// the process name matches known debugger names (LLDB, GDB, etc.).
    ///
    /// - Returns: `true` if the parent process is a known debugger.
    public func checkParentProcess() -> Bool {
        let parentPid = getppid()
        guard parentPid > 1 else { return false }

        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, parentPid]

        let result = sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0)
        guard result == 0 else { return false }

        let processName = withUnsafePointer(to: info.kp_proc.p_comm) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN) + 1) { charPtr in
                String(cString: charPtr)
            }
        }

        let lowercaseName = processName.lowercased()
        for debuggerName in Self.debuggerProcessNames {
            if lowercaseName.contains(debuggerName) {
                return true
            }
        }

        return false
    }

    /// Checks for suspicious parent process IDs.
    ///
    /// On iOS, normal app launches have `launchd` (PID 1) as the parent.
    /// A parent PID of 0 or any other value may indicate a debugger launch.
    /// However, PID 1 (launchd) is considered normal.
    ///
    /// - Returns: `true` if the parent PID is suspicious.
    public func checkSuspiciousParentPid() -> Bool {
        let parentPid = getppid()

        // PID 1 is launchd (normal parent for iOS apps)
        // PID 0 is the kernel
        // Any other PID on iOS could indicate a debugger or injection
        if parentPid == 0 {
            return true
        }

        // On device, the parent should be launchd (1) or SpringBoard
        // In non-jailbroken environments, parentPid > 1 can be suspicious
        // but we check this heuristic lightly to avoid false positives
        // on macOS or in unit test runners
        return false
    }

    /// Checks for debugger-specific environment variables.
    ///
    /// Certain environment variables are set when an app is launched
    /// under a debugger or with library injection enabled. Their presence
    /// may indicate a compromised runtime environment.
    ///
    /// - Returns: `true` if debugger-related environment variables are found.
    public func checkDebuggerEnvironment() -> Bool {
        let env = ProcessInfo.processInfo.environment

        for envVar in Self.debuggerEnvVars {
            if env[envVar] != nil {
                return true
            }
        }

        return false
    }

    // MARK: - Breakpoint & Watchpoint Detection

    #if arch(arm64)

    /// Checks if a software breakpoint has been placed at a function address.
    ///
    /// Scans the function's instruction memory for ARM64 breakpoint opcodes:
    /// - ARM: `0xe7ffdefe` (BKPT)
    /// - ARM64: `0xd4200000` (BRK #0)
    ///
    /// - Parameters:
    ///   - functionAddr: Pointer to the start of the function to check.
    ///   - functionSize: Number of bytes to scan. If `nil`, scans the memory region.
    /// - Returns: `true` if a breakpoint instruction is found.
    public func hasBreakpointAt(_ functionAddr: UnsafeRawPointer, functionSize: vm_size_t? = nil) -> Bool {
        let size: vm_size_t
        if let provided = functionSize {
            size = provided
        } else {
            // Use vm_region to determine the memory region size
            var address: vm_address_t = vm_address_t(UInt(bitPattern: functionAddr))
            var regionSize: vm_size_t = 0
            var info = vm_region_basic_info_data_64_t()
            var infoCount = mach_msg_type_number_t(
                MemoryLayout<vm_region_basic_info_data_64_t>.size / MemoryLayout<Int32>.size
            )
            var objectName: mach_port_t = 0

            let kr = vm_region_64(
                mach_task_self_,
                &address,
                &regionSize,
                VM_REGION_BASIC_INFO_64,
                withUnsafeMutablePointer(to: &info) {
                    $0.withMemoryRebound(to: Int32.self, capacity: Int(infoCount)) { $0 }
                },
                &infoCount,
                &objectName
            )
            guard kr == KERN_SUCCESS else { return false }

            // Only scan up to end of region from our start address
            let startAddr = UInt(bitPattern: functionAddr)
            let regionEnd = UInt(address) + UInt(regionSize)
            size = vm_size_t(regionEnd - startAddr)
        }

        let instructionCount = Int(size) / MemoryLayout<UInt32>.size
        let instructions = functionAddr.assumingMemoryBound(to: UInt32.self)

        let ARM_BRK: UInt32 = 0xe7ffdefe
        let ARM64_BRK: UInt32 = 0xd4200000

        for i in 0..<instructionCount {
            let instruction = instructions[i]
            if instruction == ARM_BRK || instruction == ARM64_BRK {
                return true
            }
        }

        return false
    }

    /// Checks if hardware watchpoints are set by inspecting debug registers.
    ///
    /// Uses the Mach API to enumerate threads and read ARM64 debug state.
    /// A non-zero watchpoint value register (`__wvr`) indicates an active
    /// hardware watchpoint, typically set by a debugger.
    ///
    /// - Returns: `true` if a watchpoint is detected on any thread.
    public func checkWatchpoints() -> Bool {
        var threadList: thread_act_array_t?
        var threadCount: mach_msg_type_number_t = 0

        let kr = task_threads(mach_task_self_, &threadList, &threadCount)
        guard kr == KERN_SUCCESS, let threads = threadList else { return false }

        defer {
            let size = vm_size_t(threadCount) * vm_size_t(MemoryLayout<thread_act_t>.size)
            vm_deallocate(mach_task_self_, vm_address_t(bitPattern: threads), size)
        }

        for i in 0..<Int(threadCount) {
            var state = arm_debug_state64_t()
            var count = mach_msg_type_number_t(
                MemoryLayout<arm_debug_state64_t>.size / MemoryLayout<UInt32>.size
            )

            let result = withUnsafeMutablePointer(to: &state) { statePtr in
                statePtr.withMemoryRebound(to: natural_t.self, capacity: Int(count)) { natPtr in
                    thread_get_state(
                        threads[i],
                        ARM_DEBUG_STATE64,
                        natPtr,
                        &count
                    )
                }
            }

            if result == KERN_SUCCESS {
                // Check watchpoint value registers (__wvr)
                // A non-zero value means a watchpoint is active
                let wvr = withUnsafePointer(to: state.__wvr) { ptr in
                    ptr.withMemoryRebound(to: UInt64.self, capacity: 1) { $0.pointee }
                }
                if wvr != 0 {
                    return true
                }
            }
        }

        return false
    }

    #endif
}
