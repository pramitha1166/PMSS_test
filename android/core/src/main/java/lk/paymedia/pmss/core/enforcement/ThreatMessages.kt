/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.enforcement

import lk.paymedia.pmss.core.models.ThreatClass

/**
 * Human-readable threat messages for use in warning dialogs and the
 * block screen.
 *
 * Each [ThreatClass] maps to:
 * - A short **warning title** (used in dialog titles and Toast messages)
 * - A **warning message** (used in the WARN dialog body)
 * - A **blocked message** (used on the BLOCK screen)
 * - A **guidance** text (tells the user what they can do to fix it)
 *
 * Messages are designed to be informative but not overly technical.
 * They explain what was detected and why it matters, without revealing
 * internal detection logic.
 */
object ThreatMessages {

    /**
     * Returns a short title for the warning dialog.
     */
    fun getWarningTitle(threatClass: ThreatClass): String {
        return when (threatClass) {
            // AppShield
            ThreatClass.FRIDA_DETECTED -> "Code Injection Tool Detected"
            ThreatClass.XPOSED_DETECTED -> "Hooking Framework Detected"
            ThreatClass.DEBUGGER_ATTACHED -> "Debugger Detected"
            ThreatClass.APP_SIGNATURE_MISMATCH -> "App Integrity Compromised"
            ThreatClass.EMULATOR_DETECTED -> "Emulator Detected"
            ThreatClass.BINARY_TAMPERED -> "App Tampered"
            ThreatClass.VIRTUAL_SPACE_DETECTED -> "Cloned App Environment"

            // OverlayShield
            ThreatClass.OVERLAY_DETECTED -> "Screen Overlay Detected"
            ThreatClass.ACCESSIBILITY_ABUSE -> "Accessibility Service Risk"
            ThreatClass.TAPJACKING -> "Touch Interception Detected"
            ThreatClass.SCREEN_RECORDING -> "Screen Recording Active"
            ThreatClass.CUSTOM_KEYBOARD -> "Non-Standard Keyboard Detected"

            // RATShield
            ThreatClass.KNOWN_RAT_INSTALLED -> "Malicious App Detected"
            ThreatClass.ACCESSIBILITY_RAT -> "Remote Access Threat"
            ThreatClass.C2_TRAFFIC -> "Suspicious Network Activity"
            ThreatClass.PROCESS_INJECTION -> "Process Tampering Detected"
            ThreatClass.REMOTE_DESKTOP_ACTIVE -> "Remote Access Active"
            ThreatClass.DEVICE_ADMIN_ABUSE -> "Device Admin Abuse"
            ThreatClass.SUSPICIOUS_PERMISSIONS -> "Suspicious App Permissions"
            ThreatClass.NOTIFICATION_LISTENER_ABUSE -> "Notification Interception Risk"

            // DeviceShield
            ThreatClass.ROOT_DETECTED -> "Rooted Device Detected"
            ThreatClass.JAILBREAK_DETECTED -> "Jailbroken Device Detected"
            ThreatClass.OS_OUTDATED -> "Outdated Operating System"
            ThreatClass.SIDELOADED_APP -> "Unofficial App Installation"
            ThreatClass.NO_SCREEN_LOCK -> "No Screen Lock"
            ThreatClass.DEVELOPER_OPTIONS -> "Developer Options Enabled"
            ThreatClass.NO_HSM -> "Limited Hardware Security"
            ThreatClass.INSECURE_NETWORK -> "Insecure Network Connection"

            // CryptoShield
            ThreatClass.PLAY_INTEGRITY_FAIL -> "Device Integrity Check Failed"
            ThreatClass.APP_ATTEST_FAIL -> "App Attestation Failed"
            ThreatClass.TLS_DOWNGRADE -> "Connection Security Downgrade"
            ThreatClass.CERT_PIN_FAILURE -> "Certificate Verification Failed"
            ThreatClass.CLEARTEXT_TRAFFIC -> "Unencrypted Connection Detected"

            // AuthShield
            ThreatClass.AUTH_FAILURE -> "Authentication Anomaly"
            ThreatClass.CREDENTIAL_COMPROMISED -> "Credential Risk Detected"
            ThreatClass.REPLAY_ATTACK -> "Authentication Replay Detected"

            // BiometricShield
            ThreatClass.BIOMETRIC_SPOOF -> "Biometric Spoofing Detected"
            ThreatClass.BEHAVIOURAL_ANOMALY -> "Unusual Usage Pattern"

            // Core: SDK self-protection
            ThreatClass.CONFIG_TAMPERING -> "Security Configuration Tampering"
        }
    }

    /**
     * Returns the warning message for the WARN dialog body.
     */
    fun getWarningMessage(threatClass: ThreatClass): String {
        return when (threatClass) {
            // AppShield
            ThreatClass.FRIDA_DETECTED ->
                "A code injection tool has been detected on this device. This tool can be used to intercept sensitive data. Please remove it for your security."

            ThreatClass.XPOSED_DETECTED ->
                "A hooking framework has been detected that can modify app behaviour. This may compromise the security of your transactions."

            ThreatClass.DEBUGGER_ATTACHED ->
                "A debugger is attached to this app. This could allow an attacker to inspect sensitive data in memory."

            ThreatClass.APP_SIGNATURE_MISMATCH ->
                "This app's signature does not match the expected certificate. The app may have been tampered with or repackaged."

            ThreatClass.EMULATOR_DETECTED ->
                "This app is running in an emulator or virtual device. For security, some features may be restricted."

            ThreatClass.BINARY_TAMPERED ->
                "The app binary has been modified. This could indicate tampering or repackaging by a malicious actor."

            ThreatClass.VIRTUAL_SPACE_DETECTED ->
                "This app is running inside a cloned or virtual environment. For your security, this app must run directly on your device, not inside a virtual space or dual-app container."

            // OverlayShield
            ThreatClass.OVERLAY_DETECTED ->
                "Another app is drawing over this app. This could be used to intercept your input or show fake content. Please close the overlay app."

            ThreatClass.ACCESSIBILITY_ABUSE ->
                "An accessibility service may be reading your screen content or controlling this app. Review your accessibility settings."

            ThreatClass.TAPJACKING ->
                "Another app may be intercepting your touch input. Please check for overlapping apps and close them."

            ThreatClass.SCREEN_RECORDING ->
                "Screen recording or screen sharing is currently active. Your sensitive data may be visible to others."

            ThreatClass.CUSTOM_KEYBOARD ->
                "A non-standard keyboard is active. Custom keyboards can potentially log your keystrokes. Consider switching to the default keyboard."

            // RATShield
            ThreatClass.KNOWN_RAT_INSTALLED ->
                "A potentially malicious app has been detected on your device. This app may be used to steal your data or control your device remotely."

            ThreatClass.ACCESSIBILITY_RAT ->
                "An app is using accessibility services in a way that resembles a remote access trojan. Your device may be controlled remotely."

            ThreatClass.C2_TRAFFIC ->
                "Suspicious network traffic has been detected that may indicate communication with a command-and-control server."

            ThreatClass.PROCESS_INJECTION ->
                "Another process has injected code into this app. This could be used to steal data or modify app behaviour."

            ThreatClass.REMOTE_DESKTOP_ACTIVE ->
                "A remote desktop or screen sharing app is currently active. Someone may be watching or controlling your device."

            ThreatClass.DEVICE_ADMIN_ABUSE ->
                "An app with device administrator privileges is behaving suspiciously. It may have excessive control over your device."

            ThreatClass.SUSPICIOUS_PERMISSIONS ->
                "An installed app has a suspicious combination of permissions that could be used to compromise your security."

            ThreatClass.NOTIFICATION_LISTENER_ABUSE ->
                "An app may be reading your notifications, which could include OTP codes and authentication messages."

            // DeviceShield
            ThreatClass.ROOT_DETECTED ->
                "This device has been rooted. Rooted devices are more vulnerable to security threats and may not protect your data adequately."

            ThreatClass.JAILBREAK_DETECTED ->
                "This device has been jailbroken. Jailbroken devices bypass important security protections."

            ThreatClass.OS_OUTDATED ->
                "Your operating system is out of date and may have known security vulnerabilities. Please update to the latest version."

            ThreatClass.SIDELOADED_APP ->
                "This app was not installed from an official app store. Sideloaded apps may not have been security-vetted."

            ThreatClass.NO_SCREEN_LOCK ->
                "Your device does not have a screen lock configured. Anyone with physical access to your device can access your apps."

            ThreatClass.DEVELOPER_OPTIONS ->
                "Developer options are enabled on this device. This may expose additional attack surfaces."

            ThreatClass.NO_HSM ->
                "This device does not have a hardware security module. Cryptographic keys may be less protected."

            ThreatClass.INSECURE_NETWORK ->
                "You are connected to an open or insecure network. Your data may be intercepted by others on the same network."

            // CryptoShield
            ThreatClass.PLAY_INTEGRITY_FAIL ->
                "The device integrity check failed. This device may not meet security requirements."

            ThreatClass.APP_ATTEST_FAIL ->
                "App attestation verification failed. The app environment may not be trusted."

            ThreatClass.TLS_DOWNGRADE ->
                "A TLS downgrade was detected on a network connection. An attacker may be attempting to weaken encryption."

            ThreatClass.CERT_PIN_FAILURE ->
                "Certificate pinning validation failed. The connection to the server may have been intercepted."

            ThreatClass.CLEARTEXT_TRAFFIC ->
                "Unencrypted network traffic was detected. Your data may be visible to others on the network."

            // AuthShield
            ThreatClass.AUTH_FAILURE ->
                "An unusual authentication pattern was detected. This may indicate a brute-force attempt."

            ThreatClass.CREDENTIAL_COMPROMISED ->
                "Your credentials may have been exposed in a known data breach. Please change your password immediately."

            ThreatClass.REPLAY_ATTACK ->
                "An authentication replay attack was detected. Someone may be attempting to reuse a previous authentication session."

            // BiometricShield
            ThreatClass.BIOMETRIC_SPOOF ->
                "A biometric spoofing attempt was detected. Someone may be trying to bypass biometric authentication."

            ThreatClass.BEHAVIOURAL_ANOMALY ->
                "Unusual usage patterns have been detected that differ from your normal behaviour. This could indicate unauthorized access."

            // Core: SDK self-protection
            ThreatClass.CONFIG_TAMPERING ->
                "An in-process component attempted to alter the SDK's security configuration after initialization. The change was rejected."
        }
    }

    /**
     * Returns the message for the BLOCK screen.
     * This is more severe in tone than the warning message.
     *
     * @param offenderPkg Optional package name to include in the message.
     */
    fun getBlockedMessage(threatClass: ThreatClass, offenderPkg: String? = null): String {
        val baseMessage = when (threatClass) {
            ThreatClass.FRIDA_DETECTED ->
                "A code injection tool (Frida) has been detected. For your security, this app cannot continue running."

            ThreatClass.XPOSED_DETECTED ->
                "A hooking framework (Xposed/LSPosed) has been detected. This app cannot operate safely in this environment."

            ThreatClass.DEBUGGER_ATTACHED ->
                "A debugger is attached to this app. This session has been terminated to protect your data."

            ThreatClass.APP_SIGNATURE_MISMATCH ->
                "This app's integrity has been compromised. Please reinstall the app from the official store."

            ThreatClass.BINARY_TAMPERED ->
                "This app has been tampered with. Please uninstall and reinstall from the official store."

            ThreatClass.VIRTUAL_SPACE_DETECTED ->
                if (offenderPkg != null) {
                    "This app is running inside a virtual space ($offenderPkg). For your security, this app must be installed and run directly from the official app store."
                } else {
                    "This app is running inside a cloned or virtual environment. For your security, this app cannot operate in a virtual space."
                }

            ThreatClass.ROOT_DETECTED ->
                "This device has been rooted. For your security, this app cannot run on rooted devices."

            ThreatClass.KNOWN_RAT_INSTALLED ->
                if (offenderPkg != null) {
                    "A potentially malicious app ($offenderPkg) has been detected. Please uninstall it immediately."
                } else {
                    "A potentially malicious app has been detected on this device. Please review your installed apps."
                }

            ThreatClass.PROCESS_INJECTION ->
                "Code injection into this app has been detected. This session has been terminated for your security."

            ThreatClass.BIOMETRIC_SPOOF ->
                "A biometric spoofing attempt was detected. This session has been terminated."

            ThreatClass.REPLAY_ATTACK ->
                "An authentication replay attack was detected. This session has been terminated."

            ThreatClass.CREDENTIAL_COMPROMISED ->
                "Your credentials may be compromised. This session has been terminated. Please change your password."

            else -> "A serious security threat (${threatClass.name}) has been detected. This app cannot continue running safely."
        }

        return baseMessage
    }

    /**
     * Returns guidance text for the BLOCK screen telling the user
     * what they can do to resolve the issue.
     */
    fun getGuidance(threatClass: ThreatClass): String {
        return when (threatClass) {
            ThreatClass.FRIDA_DETECTED,
            ThreatClass.XPOSED_DETECTED ->
                "Remove the hooking/injection tools from your device and restart the app."

            ThreatClass.DEBUGGER_ATTACHED ->
                "Disconnect the debugger and restart the app."

            ThreatClass.APP_SIGNATURE_MISMATCH,
            ThreatClass.BINARY_TAMPERED ->
                "Uninstall this app and reinstall it from the official app store."

            ThreatClass.VIRTUAL_SPACE_DETECTED ->
                "Uninstall the virtual space or cloning app, then install this app directly from the official app store."

            ThreatClass.ROOT_DETECTED ->
                "Unroot your device or use an unrooted device to run this app."

            ThreatClass.KNOWN_RAT_INSTALLED ->
                "Uninstall the suspicious app, run a security scan, and restart this app."

            ThreatClass.PROCESS_INJECTION ->
                "Restart your device and check for suspicious apps. If the issue persists, contact support."

            ThreatClass.BIOMETRIC_SPOOF ->
                "Ensure you are using genuine biometric authentication. Contact support if the issue persists."

            ThreatClass.REPLAY_ATTACK,
            ThreatClass.CREDENTIAL_COMPROMISED ->
                "Change your password immediately and contact support."

            ThreatClass.OVERLAY_DETECTED,
            ThreatClass.TAPJACKING ->
                "Close any apps that may be drawing over the screen and try again."

            ThreatClass.INSECURE_NETWORK ->
                "Connect to a secure network (WPA2/WPA3 or use a trusted VPN) and try again."

            ThreatClass.NO_SCREEN_LOCK ->
                "Set up a screen lock (PIN, pattern, or biometric) in your device settings."

            ThreatClass.OS_OUTDATED ->
                "Update your device to the latest operating system version."

            else ->
                "If you believe this is an error, please contact support for assistance."
        }
    }
}
