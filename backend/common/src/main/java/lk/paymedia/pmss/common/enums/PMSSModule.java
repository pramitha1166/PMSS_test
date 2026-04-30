package lk.paymedia.pmss.common.enums;

/**
 * Enumeration of all PMSS security modules.
 * Each module represents a distinct security capability within the suite.
 */
public enum PMSSModule {

    APPSHIELD("AppShield", "Application integrity and tamper detection"),
    OVERLAYSHIELD("OverlayShield", "Screen overlay attack prevention"),
    RATSHIELD("RATShield", "Remote access trojan detection"),
    DEVICESHIELD("DeviceShield", "Device integrity and attestation"),
    CRYPTOSHIELD("CryptoShield", "Cryptographic operations and key management"),
    AUTHSHIELD("AuthShield", "Authentication and authorization"),
    BIOMETRICSHIELD("BiometricShield", "Behavioural biometric analysis");

    private final String displayName;
    private final String description;

    PMSSModule(String displayName, String description) {
        this.displayName = displayName;
        this.description = description;
    }

    public String getDisplayName() {
        return displayName;
    }

    public String getDescription() {
        return description;
    }
}
