/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.models

import com.squareup.moshi.Json

/**
 * Comprehensive enumeration of all threat classes detected by PMSS modules.
 *
 * Threat classes are grouped by the module responsible for detection.
 * Each value maps to a specific security concern that the SDK can
 * identify and act upon through the policy engine.
 */
enum class ThreatClass {

    // ── AppShield: code integrity and anti-tampering ─────────────────

    /** Frida dynamic instrumentation framework detected on the device. */
    @Json(name = "frida_detected")
    FRIDA_DETECTED,

    /** Xposed framework or LSPosed detected on the device. */
    @Json(name = "xposed_detected")
    XPOSED_DETECTED,

    /** A debugger is attached to the application process. */
    @Json(name = "debugger_attached")
    DEBUGGER_ATTACHED,

    /** Application signature does not match the expected signing certificate. */
    @Json(name = "app_signature_mismatch")
    APP_SIGNATURE_MISMATCH,

    /** Application is running inside an emulator or virtual device. */
    @Json(name = "emulator_detected")
    EMULATOR_DETECTED,

    /** Application binary has been tampered with or repackaged. */
    @Json(name = "binary_tampered")
    BINARY_TAMPERED,

    /** Application is running inside a virtual space or cloned environment. */
    @Json(name = "virtual_space_detected")
    VIRTUAL_SPACE_DETECTED,

    // ── OverlayShield: screen overlay and interaction protection ─────

    /** A screen overlay from another application is detected. */
    @Json(name = "overlay_detected")
    OVERLAY_DETECTED,

    /** An accessibility service is being abused to read or control the app. */
    @Json(name = "accessibility_abuse")
    ACCESSIBILITY_ABUSE,

    /** Touch events are being intercepted or injected (tapjacking). */
    @Json(name = "tapjacking")
    TAPJACKING,

    /** Screen recording or screen capture is active. */
    @Json(name = "screen_recording")
    SCREEN_RECORDING,

    /** A custom or potentially malicious keyboard is active. */
    @Json(name = "custom_keyboard")
    CUSTOM_KEYBOARD,

    // ── RATShield: remote access trojan detection ────────────────────

    /** A known remote access tool/trojan is installed on the device. */
    @Json(name = "known_rat_installed")
    KNOWN_RAT_INSTALLED,

    /** An accessibility-based remote access trojan is detected. */
    @Json(name = "accessibility_rat")
    ACCESSIBILITY_RAT,

    /** Suspicious command-and-control network traffic detected. */
    @Json(name = "c2_traffic")
    C2_TRAFFIC,

    /** Another process has injected code into the application. */
    @Json(name = "process_injection")
    PROCESS_INJECTION,

    /** A remote desktop application is currently active. */
    @Json(name = "remote_desktop_active")
    REMOTE_DESKTOP_ACTIVE,

    /** Device admin privileges are being abused by a suspicious application. */
    @Json(name = "device_admin_abuse")
    DEVICE_ADMIN_ABUSE,

    /** An installed application has suspicious permission combinations. */
    @Json(name = "suspicious_permissions")
    SUSPICIOUS_PERMISSIONS,

    /** A notification listener service is suspected of intercepting OTP/2FA codes. */
    @Json(name = "notification_listener_abuse")
    NOTIFICATION_LISTENER_ABUSE,

    // ── DeviceShield: device posture and environment checks ──────────

    /** Root access (su binary, Magisk, etc.) detected on the device. */
    @Json(name = "root_detected")
    ROOT_DETECTED,

    /** Jailbreak detected (primarily for cross-platform schema compatibility). */
    @Json(name = "jailbreak_detected")
    JAILBREAK_DETECTED,

    /** The device OS version is outdated and has known vulnerabilities. */
    @Json(name = "os_outdated")
    OS_OUTDATED,

    /** The application was installed from an untrusted source (sideloaded). */
    @Json(name = "sideloaded_app")
    SIDELOADED_APP,

    /** No screen lock (PIN, pattern, biometric) is configured on the device. */
    @Json(name = "no_screen_lock")
    NO_SCREEN_LOCK,

    /** Developer options are enabled on the device. */
    @Json(name = "developer_options")
    DEVELOPER_OPTIONS,

    /** No hardware security module (StrongBox/TEE) available for key storage. */
    @Json(name = "no_hsm")
    NO_HSM,

    /** Device is connected to an insecure (open/unencrypted) network. */
    @Json(name = "insecure_network")
    INSECURE_NETWORK,

    // ── CryptoShield: cryptographic and network security ─────────────

    /** Google Play Integrity API check failed. */
    @Json(name = "play_integrity_fail")
    PLAY_INTEGRITY_FAIL,

    /** Apple App Attest check failed (cross-platform schema compatibility). */
    @Json(name = "app_attest_fail")
    APP_ATTEST_FAIL,

    /** A TLS downgrade attack was detected on a network connection. */
    @Json(name = "tls_downgrade")
    TLS_DOWNGRADE,

    /** Certificate pinning validation failed for a backend connection. */
    @Json(name = "cert_pin_failure")
    CERT_PIN_FAILURE,

    /** Cleartext (unencrypted) network traffic detected from the app. */
    @Json(name = "cleartext_traffic")
    CLEARTEXT_TRAFFIC,

    // ── AuthShield: authentication anomalies ────────────────────────

    /** Authentication failure detected (brute force, invalid credentials). */
    @Json(name = "auth_failure")
    AUTH_FAILURE,

    /** User credentials have been found in a known breach database. */
    @Json(name = "credential_compromised")
    CREDENTIAL_COMPROMISED,

    /** A replay attack on an authentication token or challenge was detected. */
    @Json(name = "replay_attack")
    REPLAY_ATTACK,

    // ── BiometricShield: biometric and behavioural authentication ────

    /** A biometric spoofing attempt was detected. */
    @Json(name = "biometric_spoof")
    BIOMETRIC_SPOOF,

    /** Behavioural biometrics indicate an anomalous usage pattern. */
    @Json(name = "behavioural_anomaly")
    BEHAVIOURAL_ANOMALY,

    // ── Core: SDK self-protection ────────────────────────────────────

    /**
     * Post-initialization attempt to mutate a frozen SDK configuration
     * field (e.g. toggling `offlineMode` after `PMSS.init`). The mutation
     * is rejected; the event is reported so operators can investigate.
     */
    @Json(name = "config_tampering")
    CONFIG_TAMPERING
}
