package lk.paymedia.pmss.console.model;

/**
 * Canonical role enum for admin console users (F17 RBAC).
 *
 * <p>Role hierarchy (descending privilege):
 * <ul>
 *   <li>{@link #SUPER_ADMIN}   — full platform access, can create/delete other users, rotate keys</li>
 *   <li>{@link #TENANT_ADMIN}  — full access within their tenant (org)</li>
 *   <li>{@link #SEC_ANALYST}   — read-only on all tenant data, full PII visibility</li>
 *   <li>{@link #VIEWER}        — dashboard-only read with PII redaction</li>
 * </ul>
 */
public enum UserRole {
    SUPER_ADMIN,
    TENANT_ADMIN,
    SEC_ANALYST,
    VIEWER;

    /** Spring authority string, e.g. {@code "ROLE_TENANT_ADMIN"}. */
    public String authority() {
        return "ROLE_" + name();
    }

    /** Map legacy role names from older AdminRole enum. */
    public static UserRole fromLegacy(String legacy) {
        if (legacy == null) return VIEWER;
        return switch (legacy) {
            case "SUPER_ADMIN" -> SUPER_ADMIN;
            case "ORG_ADMIN", "TENANT_ADMIN" -> TENANT_ADMIN;
            case "ORG_VIEWER", "VIEWER" -> VIEWER;
            case "SEC_ANALYST" -> SEC_ANALYST;
            default -> VIEWER;
        };
    }
}
