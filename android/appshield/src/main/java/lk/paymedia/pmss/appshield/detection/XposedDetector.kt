/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.appshield.detection

import android.content.Context
import android.content.pm.PackageManager
import lk.paymedia.pmss.core.util.PMSSLogger
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader

/**
 * Multi-signal detector for Xposed and LSPosed hooking frameworks.
 *
 * Xposed is a framework that enables runtime modification of Android
 * applications and system services without modifying APK files. LSPosed
 * is its modern successor, using Riru or Zygisk for injection, making it
 * harder to detect through traditional methods.
 *
 * ## Detection Signals
 *
 * 1. **Class reflection** -- Attempt to load `XposedBridge` and
 *    `XposedHelpers` classes via `Class.forName()`.
 * 2. **Filesystem artifacts** -- Check for `XposedBridge.jar` in
 *    `/system/framework/`, `/data/adb/lspd`, and `xposed.prop`.
 * 3. **Package detection** -- Check for the LSPosed manager package.
 * 4. **System properties** -- Scan for xposed-related system properties.
 * 5. **Stack trace analysis** -- Inspect the current thread's stack
 *    trace for Xposed hook frames.
 *
 * ## Thread Safety
 *
 * All methods are safe to call from any thread. Context-dependent
 * checks require a valid application [Context].
 */
object XposedDetector {

    private const val TAG = "XposedDetector"

    /** Xposed framework classes to probe via reflection. */
    private val XPOSED_CLASSES = listOf(
        "de.robv.android.xposed.XposedBridge",
        "de.robv.android.xposed.XposedHelpers",
        "de.robv.android.xposed.XC_MethodHook",
        "de.robv.android.xposed.XC_MethodReplacement",
        "de.robv.android.xposed.callbacks.XC_LoadPackage"
    )

    /** Filesystem paths indicating Xposed/LSPosed installation. */
    private val XPOSED_FILE_PATHS = listOf(
        "/system/framework/XposedBridge.jar",
        "/system/xposed.prop",
        "/data/adb/lspd",
        "/data/adb/lspd/config",
        "/data/misc/riru/modules/lsposed",
        "/data/adb/modules/zygisk_lsposed",
        "/data/adb/modules/riru_lsposed",
        "/system/lib/libxposed_art.so",
        "/system/lib64/libxposed_art.so"
    )

    /** Package names for Xposed and LSPosed installer/manager apps. */
    private val XPOSED_PACKAGES = listOf(
        "de.robv.android.xposed.installer",
        "org.lsposed.manager",
        "io.github.lsposed.manager",
        "org.meowcat.edxposed.manager",
        "com.solohsu.android.edxp.manager"
    )

    /** System property keys that may indicate Xposed presence. */
    private val XPOSED_PROPERTIES = listOf(
        "ro.xposed.version",
        "persist.riru.enable",
        "ro.zygisk.enabled"
    )

    /**
     * Runs all Xposed/LSPosed detection signals and returns a
     * consolidated result.
     *
     * @param context The application [Context] used for package manager queries.
     * @return [XposedDetectionResult] with per-signal breakdown.
     */
    fun detect(context: Context): XposedDetectionResult {
        val signals = mutableListOf<String>()

        val bridgeLoaded = checkXposedClasses(
            "de.robv.android.xposed.XposedBridge", signals
        )
        val helpersLoaded = checkXposedClasses(
            "de.robv.android.xposed.XposedHelpers", signals
        )
        val otherClassesLoaded = checkAllXposedClasses(signals)
        val filePresent = checkFilesystemArtifacts(signals)
        val lsposedDetected = checkInstalledPackages(context, signals)
        val propsDetected = checkSystemProperties(signals)
        val stackTraceDetected = checkStackTrace(signals)

        val detected = bridgeLoaded || helpersLoaded || otherClassesLoaded ||
            filePresent || lsposedDetected || propsDetected || stackTraceDetected

        if (detected) {
            PMSSLogger.w(TAG, "Xposed/LSPosed detected with ${signals.size} signal(s)")
        }

        return XposedDetectionResult(
            detected = detected,
            signals = signals.toList(),
            xposedBridgeLoaded = bridgeLoaded,
            xposedHelpersLoaded = helpersLoaded,
            lsposedDetected = lsposedDetected,
            xposedFilePresent = filePresent,
            xposedInStackTrace = stackTraceDetected
        )
    }

    /**
     * Attempts to load a specific Xposed class via reflection.
     *
     * If the class is loadable, Xposed framework code is present
     * in the classpath, which strongly indicates active hooking.
     *
     * @param className Fully qualified class name to probe.
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if the class was successfully loaded.
     */
    private fun checkXposedClasses(
        className: String,
        signals: MutableList<String>
    ): Boolean {
        return try {
            Class.forName(className)
            signals.add("Xposed class loadable: $className")
            true
        } catch (e: ClassNotFoundException) {
            false
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Unexpected error checking class $className: ${e.message}")
            false
        }
    }

    /**
     * Probes all known Xposed classes beyond the two primary ones.
     *
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if any additional Xposed class was found.
     */
    private fun checkAllXposedClasses(signals: MutableList<String>): Boolean {
        // Skip the first two as they are checked individually
        val additionalClasses = XPOSED_CLASSES.drop(2)
        var found = false
        for (className in additionalClasses) {
            try {
                Class.forName(className)
                signals.add("Xposed class loadable: $className")
                found = true
            } catch (e: ClassNotFoundException) {
                // Expected on clean devices
            } catch (e: Exception) {
                // Ignore unexpected errors
            }
        }
        return found
    }

    /**
     * Checks the filesystem for Xposed/LSPosed installation artifacts.
     *
     * Framework JAR files, configuration files, and native libraries
     * in system partitions indicate a persistent Xposed installation.
     *
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if any Xposed file was found.
     */
    private fun checkFilesystemArtifacts(signals: MutableList<String>): Boolean {
        var found = false
        for (path in XPOSED_FILE_PATHS) {
            try {
                if (File(path).exists()) {
                    signals.add("Xposed filesystem artifact found: $path")
                    found = true
                }
            } catch (e: SecurityException) {
                // Access denied is normal for some system paths
            }
        }
        return found
    }

    /**
     * Checks for installed Xposed/LSPosed manager packages.
     *
     * The presence of a framework manager app is a strong indicator
     * that the hooking framework is installed (though not necessarily
     * active for this app).
     *
     * @param context The application [Context].
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if any Xposed-related package is installed.
     */
    @Suppress("DEPRECATION")
    private fun checkInstalledPackages(
        context: Context,
        signals: MutableList<String>
    ): Boolean {
        var found = false
        val pm = context.packageManager
        for (packageName in XPOSED_PACKAGES) {
            try {
                pm.getPackageInfo(packageName, 0)
                signals.add("Xposed manager package installed: $packageName")
                found = true
            } catch (e: PackageManager.NameNotFoundException) {
                // Package not installed
            } catch (e: Exception) {
                PMSSLogger.d(TAG, "Error checking package $packageName: ${e.message}")
            }
        }
        return found
    }

    /**
     * Checks system properties for Xposed-related entries.
     *
     * Some Xposed variants set system properties during boot to
     * indicate framework version or activation state.
     *
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if any Xposed-related system property was found.
     */
    private fun checkSystemProperties(signals: MutableList<String>): Boolean {
        var found = false
        for (propKey in XPOSED_PROPERTIES) {
            try {
                val value = getSystemProperty(propKey)
                if (value.isNotBlank()) {
                    signals.add("Xposed system property set: $propKey=$value")
                    found = true
                }
            } catch (e: Exception) {
                // Ignore property read failures
            }
        }
        return found
    }

    /**
     * Inspects the current thread's stack trace for Xposed hook frames.
     *
     * When Xposed hooks a method, its framework classes appear in the
     * call stack. This can detect active hooking even when other signals
     * are hidden.
     *
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if Xposed frames were found in the stack trace.
     */
    private fun checkStackTrace(signals: MutableList<String>): Boolean {
        return try {
            val stackTrace = Thread.currentThread().stackTrace
            for (element in stackTrace) {
                val className = element.className
                // Check for actual Xposed framework packages, not our own detector classes
                if (className.startsWith("de.robv.android.xposed") ||
                    className.startsWith("io.github.lsposed") ||
                    className.startsWith("org.lsposed") ||
                    className.startsWith("org.meowcat.edxposed")
                ) {
                    signals.add(
                        "Xposed class in stack trace: ${element.className}.${element.methodName}"
                    )
                    return true
                }
            }
            false
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Stack trace inspection failed: ${e.message}")
            false
        }
    }

    /**
     * Reads a system property via reflection on `android.os.SystemProperties`.
     *
     * This is an internal API, so we access it via reflection. If the
     * reflection fails, an empty string is returned.
     *
     * @param key The system property key.
     * @return The property value, or an empty string if not set or inaccessible.
     */
    @Suppress("PrivateApi")
    private fun getSystemProperty(key: String): String {
        return try {
            val clazz = Class.forName("android.os.SystemProperties")
            val getMethod = clazz.getMethod("get", String::class.java)
            (getMethod.invoke(null, key) as? String).orEmpty()
        } catch (e: Exception) {
            ""
        }
    }
}
