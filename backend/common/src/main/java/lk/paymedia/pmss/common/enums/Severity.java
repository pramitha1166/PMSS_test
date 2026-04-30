package lk.paymedia.pmss.common.enums;

/**
 * Severity levels for security events.
 * Maps to standard SIEM severity classifications.
 */
public enum Severity {

    INFO(0, "Informational event, no threat detected"),
    LOW(1, "Low severity, minimal risk"),
    MEDIUM(2, "Medium severity, potential risk"),
    HIGH(3, "High severity, active threat detected"),
    CRITICAL(4, "Critical severity, immediate action required");

    private final int level;
    private final String description;

    Severity(int level, String description) {
        this.level = level;
        this.description = description;
    }

    public int getLevel() {
        return level;
    }

    public String getDescription() {
        return description;
    }

    /**
     * Determines if this severity is at least as high as the given threshold.
     */
    public boolean isAtLeast(Severity threshold) {
        return this.level >= threshold.level;
    }
}
