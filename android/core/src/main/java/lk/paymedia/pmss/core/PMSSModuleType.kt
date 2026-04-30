/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core

import com.squareup.moshi.Json

/**
 * Enumeration of all available PMSS SDK modules.
 *
 * Each module type corresponds to a specific security domain.
 * Modules are registered with the [PMSS] singleton during
 * initialization and activated based on the [PMSSConfig].
 *
 * @property displayName Human-readable name for the module.
 */
enum class PMSSModuleType(val displayName: String) {

    /** Code integrity, anti-tampering, and anti-reversing protection. */
    @Json(name = "appshield")
    APPSHIELD("AppShield"),

    /** Screen overlay, tapjacking, and interaction protection. */
    @Json(name = "overlayshield")
    OVERLAYSHIELD("OverlayShield"),

    /** Remote access trojan and remote control detection. */
    @Json(name = "ratshield")
    RATSHIELD("RATShield"),

    /** Device posture, root/jailbreak, and environment checks. */
    @Json(name = "deviceshield")
    DEVICESHIELD("DeviceShield"),

    /** Cryptographic operations, TLS/certificate pinning, and network security. */
    @Json(name = "cryptoshield")
    CRYPTOSHIELD("CryptoShield"),

    /** Authentication anomaly detection and credential protection. */
    @Json(name = "authshield")
    AUTHSHIELD("AuthShield"),

    /** Biometric verification and behavioural biometrics. */
    @Json(name = "biometricshield")
    BIOMETRICSHIELD("BiometricShield"),

    /** Central orchestration and risk aggregation across all modules. */
    @Json(name = "orchestration")
    ORCHESTRATION("Orchestration")
}
