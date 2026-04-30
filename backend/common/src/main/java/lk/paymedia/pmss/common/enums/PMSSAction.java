package lk.paymedia.pmss.common.enums;

/**
 * Enumeration of actions that PMSS can take in response to a security event.
 * Ordered by escalation level from least to most severe.
 */
public enum PMSSAction {

    ALLOW("Event observed, no action required"),
    REPORT("Event logged and reported for analysis"),
    WARN("User or system warned about the threat"),
    BLOCK("Threat blocked, operation prevented"),
    KILL("Session or process terminated immediately");

    private final String description;

    PMSSAction(String description) {
        this.description = description;
    }

    public String getDescription() {
        return description;
    }
}
