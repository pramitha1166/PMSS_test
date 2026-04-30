/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.overlayshield.detection

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.view.inputmethod.InputMethodInfo
import android.view.inputmethod.InputMethodManager
import lk.paymedia.pmss.core.util.PMSSLogger

/**
 * Detects non-system and potentially malicious keyboards (IMEs)
 * that could be used to capture keystrokes.
 *
 * Custom keyboards have full access to all text typed by the user,
 * including passwords, PINs, and sensitive financial information.
 * A malicious keyboard could silently exfiltrate this data.
 *
 * ## Detection Strategy
 *
 * 1. Enumerate all enabled input methods via [InputMethodManager].
 * 2. Classify each IME as system or third-party.
 * 3. Check against a configurable whitelist of trusted keyboards.
 * 4. Identify the currently active keyboard for special attention.
 *
 * ## Thread Safety
 *
 * All public methods are thread-safe.
 *
 * @param context The application context.
 * @param trustedPackages Set of package names for keyboards that
 *     should not trigger alerts even if they are third-party.
 */
internal class KeyboardDetector(
    private val context: Context,
    private val trustedPackages: Set<String>
) {

    private val inputMethodManager: InputMethodManager? =
        context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager

    private val packageManager: PackageManager = context.packageManager

    /**
     * Performs a full keyboard detection scan.
     *
     * Enumerates all enabled input methods, identifies non-system
     * and non-trusted keyboards, and determines the currently active IME.
     *
     * @return A [KeyboardDetectionResult] with detected non-system IMEs
     *     and the currently active keyboard info.
     */
    fun detect(): KeyboardDetectionResult {
        val detectedIMEs = mutableListOf<DetectedIME>()
        var currentIMEIsTrusted = true

        try {
            val enabledIMEs = getEnabledInputMethods()
            val currentIMEId = getCurrentInputMethodId()

            for (ime in enabledIMEs) {
                val packageName = ime.packageName
                val isCurrent = ime.id == currentIMEId

                // Skip trusted and system keyboards
                if (packageName in trustedPackages) {
                    PMSSLogger.d(TAG, "Skipping trusted keyboard: $packageName")
                    continue
                }

                if (isSystemKeyboard(ime)) {
                    continue
                }

                // This is a non-system, non-trusted keyboard
                val detected = DetectedIME(
                    packageName = packageName,
                    serviceName = ime.id,
                    label = getIMELabel(ime),
                    isCurrentlyActive = isCurrent,
                    isSystemApp = false
                )
                detectedIMEs.add(detected)

                if (isCurrent) {
                    currentIMEIsTrusted = false
                    PMSSLogger.w(TAG, "Active keyboard is non-system/non-trusted: $packageName")
                }

                PMSSLogger.d(TAG, "Detected non-system keyboard: $packageName " +
                    "(active=$isCurrent)")
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Error during keyboard detection scan", e)
        }

        return KeyboardDetectionResult(
            detectedIMEs = detectedIMEs,
            hasNonSystemKeyboard = detectedIMEs.isNotEmpty(),
            currentIMEIsTrusted = currentIMEIsTrusted,
            currentIMEId = getCurrentInputMethodId()
        )
    }

    /**
     * Quick check: returns `true` if the currently active keyboard
     * is not a system or trusted keyboard.
     *
     * @return `true` if the current keyboard is potentially untrusted.
     */
    fun isCurrentKeyboardUntrusted(): Boolean {
        return try {
            val currentIMEId = getCurrentInputMethodId() ?: return false
            val enabledIMEs = getEnabledInputMethods()

            val currentIME = enabledIMEs.find { it.id == currentIMEId } ?: return false
            val packageName = currentIME.packageName

            packageName !in trustedPackages && !isSystemKeyboard(currentIME)
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Error checking current keyboard trust", e)
            false
        }
    }

    /**
     * Checks whether an input method is a system keyboard.
     *
     * A keyboard is considered "system" if it is pre-installed on
     * the device as part of the system image.
     *
     * @param imeInfo The [InputMethodInfo] to check.
     * @return `true` if the keyboard is a system application.
     */
    fun isSystemKeyboard(imeInfo: InputMethodInfo): Boolean {
        return try {
            val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getApplicationInfo(
                    imeInfo.packageName,
                    PackageManager.ApplicationInfoFlags.of(0)
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getApplicationInfo(imeInfo.packageName, 0)
            }
            (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        } catch (e: PackageManager.NameNotFoundException) {
            PMSSLogger.d(TAG, "Package not found for IME: ${imeInfo.packageName}")
            false
        }
    }

    /**
     * Returns the list of enabled input methods on the device.
     *
     * @return List of [InputMethodInfo] for enabled IMEs.
     */
    internal fun getEnabledInputMethods(): List<InputMethodInfo> {
        return try {
            inputMethodManager?.enabledInputMethodList ?: emptyList()
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to enumerate enabled input methods", e)
            emptyList()
        }
    }

    /**
     * Returns the ID of the currently active input method.
     *
     * @return The current IME ID string, or `null` if unavailable.
     */
    internal fun getCurrentInputMethodId(): String? {
        return try {
            Settings.Secure.getString(
                context.contentResolver,
                Settings.Secure.DEFAULT_INPUT_METHOD
            )
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to get current input method", e)
            null
        }
    }

    /**
     * Returns a human-readable label for an input method.
     *
     * @param imeInfo The input method to get the label for.
     * @return The label string, or the package name if unavailable.
     */
    private fun getIMELabel(imeInfo: InputMethodInfo): String {
        return try {
            imeInfo.loadLabel(packageManager).toString()
        } catch (e: Exception) {
            imeInfo.packageName
        }
    }

    /**
     * Information about a detected non-system keyboard.
     *
     * @property packageName The package name of the keyboard app.
     * @property serviceName The fully qualified IME service ID.
     * @property label Human-readable label of the keyboard.
     * @property isCurrentlyActive `true` if this is the active keyboard.
     * @property isSystemApp `true` if this is a system application.
     */
    data class DetectedIME(
        val packageName: String,
        val serviceName: String,
        val label: String,
        val isCurrentlyActive: Boolean,
        val isSystemApp: Boolean
    )

    /**
     * Result of a keyboard detection scan.
     *
     * @property detectedIMEs List of non-system, non-trusted keyboards.
     * @property hasNonSystemKeyboard `true` if any non-system keyboard
     *     is enabled.
     * @property currentIMEIsTrusted `true` if the currently active
     *     keyboard is a system or trusted keyboard.
     * @property currentIMEId The ID of the currently active IME.
     */
    data class KeyboardDetectionResult(
        val detectedIMEs: List<DetectedIME>,
        val hasNonSystemKeyboard: Boolean,
        val currentIMEIsTrusted: Boolean,
        val currentIMEId: String?
    )

    companion object {
        private const val TAG = "KeyboardDetector"
    }
}
