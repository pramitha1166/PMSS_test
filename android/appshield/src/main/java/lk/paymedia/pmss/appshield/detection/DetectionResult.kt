/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.appshield.detection

/**
 * Base class for all AppShield detection results.
 *
 * Every detector in the AppShield module returns a subclass of
 * [DetectionResult] that carries a boolean detection flag and
 * a list of human-readable signals that triggered the detection.
 *
 * @property detected `true` if the threat was detected.
 * @property signals List of signal descriptions that contributed to
 *   the detection decision. Empty when [detected] is `false`.
 */
abstract class DetectionResult(
    open val detected: Boolean,
    open val signals: List<String>
)

/**
 * Result of Frida dynamic instrumentation framework detection.
 *
 * @property detected `true` if any Frida signal was found.
 * @property signals Descriptions of the triggered Frida signals.
 * @property fridaPortOpen `true` if Frida's default port (27042) accepted a connection.
 * @property fridaLibrariesLoaded `true` if Frida agent/gadget/server libraries were
 *   found in `/proc/self/maps`.
 * @property fridaServerProcess `true` if a `frida-server` process was found in `/proc`.
 * @property r2fridaDetected `true` if r2frida artifacts were detected.
 * @property objectionDetected `true` if objection framework artifacts were detected.
 */
data class FridaDetectionResult(
    override val detected: Boolean,
    override val signals: List<String> = emptyList(),
    val fridaPortOpen: Boolean = false,
    val fridaLibrariesLoaded: Boolean = false,
    val fridaServerProcess: Boolean = false,
    val r2fridaDetected: Boolean = false,
    val objectionDetected: Boolean = false,
    /**
     * F7 — `true` when the native cross-check detected a tamper signal
     * (HMAC mismatch or java/native result disagreement).
     */
    val nativeCrossCheckTampered: Boolean = false
) : DetectionResult(detected, signals)

/**
 * Result of Xposed/LSPosed hooking framework detection.
 *
 * @property detected `true` if any Xposed signal was found.
 * @property signals Descriptions of the triggered Xposed signals.
 * @property xposedBridgeLoaded `true` if the `XposedBridge` class is loadable.
 * @property xposedHelpersLoaded `true` if the `XposedHelpers` class is loadable.
 * @property lsposedDetected `true` if LSPosed manager package is installed.
 * @property xposedFilePresent `true` if Xposed framework files exist on the filesystem.
 * @property xposedInStackTrace `true` if Xposed classes appear in the current stack trace.
 */
data class XposedDetectionResult(
    override val detected: Boolean,
    override val signals: List<String> = emptyList(),
    val xposedBridgeLoaded: Boolean = false,
    val xposedHelpersLoaded: Boolean = false,
    val lsposedDetected: Boolean = false,
    val xposedFilePresent: Boolean = false,
    val xposedInStackTrace: Boolean = false
) : DetectionResult(detected, signals)

/**
 * Result of debugger detection.
 *
 * @property detected `true` if a debugger or debugging condition was found.
 * @property signals Descriptions of the triggered debugger signals.
 * @property debuggerConnected `true` if `Debug.isDebuggerConnected()` returned `true`.
 * @property waitingForDebugger `true` if `Debug.waitingForDebugger()` returned `true`.
 * @property debuggable `true` if the application has `FLAG_DEBUGGABLE` set.
 * @property tracerPidDetected `true` if `/proc/self/status` shows a non-zero TracerPid.
 * @property adbConnected `true` if an ADB connection was detected via system properties.
 */
data class DebuggerDetectionResult(
    override val detected: Boolean,
    override val signals: List<String> = emptyList(),
    val debuggerConnected: Boolean = false,
    val waitingForDebugger: Boolean = false,
    val debuggable: Boolean = false,
    val tracerPidDetected: Boolean = false,
    val adbConnected: Boolean = false
) : DetectionResult(detected, signals)

/**
 * Result of emulator detection.
 *
 * Uses a score-based system where each signal contributes a weight.
 * The device is flagged as an emulator when the cumulative score
 * meets or exceeds the configured threshold.
 *
 * @property detected `true` if the emulator score met or exceeded the threshold.
 * @property signals Descriptions of the triggered emulator signals.
 * @property score Total accumulated emulator score.
 * @property threshold The configured threshold that [score] must reach.
 * @property confidence Confidence level as a percentage (0-100).
 */
data class EmulatorDetectionResult(
    override val detected: Boolean,
    override val signals: List<String> = emptyList(),
    val score: Int = 0,
    val threshold: Int = 0,
    val confidence: Int = 0,
    /**
     * F7 — `true` when the native cross-check detected a tamper signal
     * (HMAC mismatch or java/native result disagreement).
     */
    val nativeCrossCheckTampered: Boolean = false
) : DetectionResult(detected, signals)

/**
 * Result of APK repackaging detection.
 *
 * @property detected `true` if the app appears to have been repackaged.
 * @property signals Descriptions of the triggered repackaging signals.
 * @property signatureMismatch `true` if the signing certificate hash does
 *   not match the expected (pinned) value.
 * @property packageNameMismatch `true` if the package name does not match
 *   the expected value.
 * @property installerMismatch `true` if the app was not installed from an
 *   official store (e.g. Google Play).
 * @property actualCertHash The actual signing certificate SHA-256 hash
 *   found on the APK.
 */
data class RepackagingDetectionResult(
    override val detected: Boolean,
    override val signals: List<String> = emptyList(),
    val signatureMismatch: Boolean = false,
    val packageNameMismatch: Boolean = false,
    val installerMismatch: Boolean = false,
    val actualCertHash: String = ""
) : DetectionResult(detected, signals)

/**
 * Result of binary and resource tampering detection.
 *
 * @property detected `true` if tampering was detected.
 * @property signals Descriptions of the triggered tamper signals.
 * @property apkHashMismatch `true` if the APK file hash does not match
 *   the expected value.
 * @property dexHashMismatch `true` if the classes.dex hash does not match
 *   the expected value.
 * @property unexpectedCertificates `true` if unexpected certificates were
 *   found in `META-INF/`.
 * @property manifestTampered `true` if the `AndroidManifest.xml` digest
 *   does not match expectations.
 */
data class TamperDetectionResult(
    override val detected: Boolean,
    override val signals: List<String> = emptyList(),
    val apkHashMismatch: Boolean = false,
    val dexHashMismatch: Boolean = false,
    val unexpectedCertificates: Boolean = false,
    val manifestTampered: Boolean = false
) : DetectionResult(detected, signals)
