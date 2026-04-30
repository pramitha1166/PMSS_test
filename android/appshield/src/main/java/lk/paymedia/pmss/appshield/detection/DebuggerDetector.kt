/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.appshield.detection

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Debug
import lk.paymedia.pmss.core.util.PMSSLogger
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader

/**
 * Multi-signal detector for attached debuggers and debugging conditions.
 *
 * Debugger attachment is a primary attack vector for reverse engineering
 * and runtime manipulation of mobile applications. This detector uses
 * multiple independent signals to identify both Java-level (JDWP) and
 * native-level (ptrace) debugging.
 *
 * ## Detection Signals
 *
 * 1. **Debug.isDebuggerConnected()** -- Checks if a JDWP debugger is
 *    currently attached to the VM.
 * 2. **Debug.waitingForDebugger()** -- Checks if the VM is waiting for
 *    a debugger to connect (indicates `android:debuggable` + IDE breakpoint).
 * 3. **FLAG_DEBUGGABLE** -- Checks the application manifest flag that
 *    enables debugging.
 * 4. **TracerPid** -- Reads `/proc/self/status` for a non-zero `TracerPid`,
 *    indicating ptrace attachment (native debugger like GDB/LLDB).
 * 5. **ADB connection** -- Checks system properties for an active ADB
 *    TCP connection.
 *
 * ## Thread Safety
 *
 * All methods are safe to call from any thread.
 */
object DebuggerDetector {

    private const val TAG = "DebuggerDetector"

    /**
     * Runs all debugger detection signals and returns a consolidated result.
     *
     * @param context The application [Context].
     * @return [DebuggerDetectionResult] with per-signal breakdown.
     */
    fun detect(context: Context): DebuggerDetectionResult {
        val signals = mutableListOf<String>()

        val debuggerConnected = checkDebuggerConnected(signals)
        val waitingForDebugger = checkWaitingForDebugger(signals)
        val debuggable = checkDebuggable(context, signals)
        val tracerPid = checkTracerPid(signals)
        val adbConnected = checkAdbConnection(signals)

        // Only "hard" signals prove a debugger is actually attached:
        //  - debuggerConnected: a JDWP debugger IS connected right now
        //  - waitingForDebugger: VM is paused waiting for debugger attach
        //  - tracerPid: native debugger (GDB/LLDB) is ptrace-attached
        //
        // "Soft" signals are informational but NOT proof of active debugging:
        //  - debuggable: just means FLAG_DEBUGGABLE is set (always true for debug APKs)
        //  - adbConnected: USB debugging is enabled (common for developers)
        //
        // We still record soft signals in the event details for audit purposes,
        // but they don't trigger the DEBUGGER_ATTACHED threat on their own.
        val detected = debuggerConnected || waitingForDebugger || tracerPid

        if (detected) {
            PMSSLogger.w(TAG, "Debugger detected with ${signals.size} signal(s)")
        }

        return DebuggerDetectionResult(
            detected = detected,
            signals = signals.toList(),
            debuggerConnected = debuggerConnected,
            waitingForDebugger = waitingForDebugger,
            debuggable = debuggable,
            tracerPidDetected = tracerPid,
            adbConnected = adbConnected
        )
    }

    /**
     * Checks whether a Java debugger (JDWP) is currently connected.
     *
     * Uses the standard Android SDK method [Debug.isDebuggerConnected].
     * This is the most direct check but can be bypassed by detaching
     * before the check runs.
     *
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if a debugger is connected.
     */
    private fun checkDebuggerConnected(signals: MutableList<String>): Boolean {
        return try {
            val connected = Debug.isDebuggerConnected()
            if (connected) {
                signals.add("JDWP debugger is currently connected")
            }
            connected
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Debug.isDebuggerConnected() check failed: ${e.message}")
            false
        }
    }

    /**
     * Checks whether the VM is waiting for a debugger to attach.
     *
     * This occurs when the `android:debuggable` flag is set and the app
     * is launched in debug mode (e.g., from Android Studio with a
     * breakpoint configured).
     *
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if the VM is waiting for a debugger.
     */
    private fun checkWaitingForDebugger(signals: MutableList<String>): Boolean {
        return try {
            val waiting = Debug.waitingForDebugger()
            if (waiting) {
                signals.add("VM is waiting for debugger attachment")
            }
            waiting
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Debug.waitingForDebugger() check failed: ${e.message}")
            false
        }
    }

    /**
     * Checks whether the application has the `FLAG_DEBUGGABLE` flag set.
     *
     * Production builds should never have this flag set. Its presence
     * indicates either a debug build or that the APK has been tampered
     * with to enable debugging.
     *
     * @param context The application [Context].
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if the debuggable flag is set.
     */
    private fun checkDebuggable(
        context: Context,
        signals: MutableList<String>
    ): Boolean {
        return try {
            val isDebuggable = (context.applicationInfo.flags and
                ApplicationInfo.FLAG_DEBUGGABLE) != 0
            if (isDebuggable) {
                signals.add("Application FLAG_DEBUGGABLE is set")
            }
            isDebuggable
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "FLAG_DEBUGGABLE check failed: ${e.message}")
            false
        }
    }

    /**
     * Reads `/proc/self/status` and checks for a non-zero `TracerPid`.
     *
     * A non-zero `TracerPid` indicates that another process has attached
     * to this process via `ptrace()`, which is how native debuggers
     * (GDB, LLDB) and some instrumentation tools operate.
     *
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if a non-zero TracerPid was found.
     */
    private fun checkTracerPid(signals: MutableList<String>): Boolean {
        return try {
            val statusFile = File("/proc/self/status")
            if (!statusFile.exists()) return false

            BufferedReader(InputStreamReader(statusFile.inputStream())).use { reader ->
                var line = reader.readLine()
                while (line != null) {
                    if (line.startsWith("TracerPid:")) {
                        val tracerPid = line.substringAfter("TracerPid:")
                            .trim()
                            .toIntOrNull() ?: 0
                        if (tracerPid > 0) {
                            signals.add("Non-zero TracerPid detected: $tracerPid (ptrace attached)")
                            return true
                        }
                        return false
                    }
                    line = reader.readLine()
                }
            }
            false
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "TracerPid check failed: ${e.message}")
            false
        }
    }

    /**
     * Checks system properties for an active ADB connection.
     *
     * When ADB is connected, the `service.bootanim.exit` and
     * `sys.usb.state` properties may indicate a debugging-capable
     * USB connection.
     *
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if ADB appears to be connected.
     */
    @Suppress("PrivateApi")
    private fun checkAdbConnection(signals: MutableList<String>): Boolean {
        return try {
            val clazz = Class.forName("android.os.SystemProperties")
            val getMethod = clazz.getMethod("get", String::class.java)

            // Check if ADB over network is enabled
            val adbPort = (getMethod.invoke(null, "service.adb.tcp.port") as? String).orEmpty()
            if (adbPort.isNotBlank() && adbPort != "-1" && adbPort != "0") {
                signals.add("ADB over TCP is enabled on port $adbPort")
                return true
            }

            // Check USB debugging state
            val usbConfig = (getMethod.invoke(null, "sys.usb.config") as? String).orEmpty()
            if (usbConfig.contains("adb")) {
                // USB ADB is common during development; flag it but with lower severity
                signals.add("USB ADB is enabled (sys.usb.config=$usbConfig)")
                return true
            }

            false
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "ADB connection check failed: ${e.message}")
            false
        }
    }
}
