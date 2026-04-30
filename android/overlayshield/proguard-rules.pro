# ============================================================================
# ProGuard / R8 rules for PMSS OverlayShield module
#
# Public API classes are kept so consuming apps can reference them.
# Internal detection logic is obfuscated for security.
# ============================================================================

# ---------- Public API ----------

-keep public class lk.paymedia.pmss.overlayshield.OverlayShieldModule {
    public *;
}

-keep public class lk.paymedia.pmss.overlayshield.OverlayShieldConfig {
    public *;
}

-keep public class lk.paymedia.pmss.overlayshield.OverlayShieldConfig$Builder {
    public *;
}

# ---------- Protection utilities (public API for integrators) ----------

-keep public class lk.paymedia.pmss.overlayshield.protection.SecureWindowManager {
    public *;
}

-keep public class lk.paymedia.pmss.overlayshield.protection.SecureInputField {
    public *;
}

# ---------- Detection result models ----------

-keep public class lk.paymedia.pmss.overlayshield.detection.OverlayDetector$OverlayInfo {
    public *;
}

-keep public class lk.paymedia.pmss.overlayshield.detection.AccessibilityDetector$AccessibilityDetectionResult {
    public *;
}

-keep public class lk.paymedia.pmss.overlayshield.detection.AccessibilityDetector$FlaggedService {
    public *;
}

-keep public class lk.paymedia.pmss.overlayshield.detection.TapjackingDetector$TapjackingDetectionResult {
    public *;
}

-keep public class lk.paymedia.pmss.overlayshield.detection.ScreenRecordingDetector$ScreenRecordingDetectionResult {
    public *;
}

-keep public class lk.paymedia.pmss.overlayshield.detection.KeyboardDetector$KeyboardDetectionResult {
    public *;
}

# ---------- Kotlin metadata ----------

-keep class kotlin.Metadata { *; }

-keepclassmembers class **$WhenMappings {
    <fields>;
}

# JDK desugaring
-dontwarn java.lang.invoke.StringConcatFactory
