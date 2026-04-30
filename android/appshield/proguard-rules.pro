# ============================================================================
# ProGuard / R8 rules for PMSS AppShield module
#
# Public API classes are kept so consuming apps and SDK modules can
# reference them. Internal detection logic is obfuscated to make
# reverse engineering of the security checks more difficult.
# ============================================================================

# ---------- Public API: keep AppShieldModule for registration ----------

-keep public class lk.paymedia.pmss.appshield.AppShieldModule {
    public *;
}

-keep public class lk.paymedia.pmss.appshield.AppShieldConfig {
    public *;
}

-keep public class lk.paymedia.pmss.appshield.AppShieldConfig$Companion {
    public *;
}

# ---------- Detection results: keep for public API consumers ----------

-keep public class lk.paymedia.pmss.appshield.detection.DetectionResult {
    public *;
}

-keep public class lk.paymedia.pmss.appshield.detection.FridaDetectionResult {
    public *;
}

-keep public class lk.paymedia.pmss.appshield.detection.XposedDetectionResult {
    public *;
}

-keep public class lk.paymedia.pmss.appshield.detection.DebuggerDetectionResult {
    public *;
}

-keep public class lk.paymedia.pmss.appshield.detection.EmulatorDetectionResult {
    public *;
}

-keep public class lk.paymedia.pmss.appshield.detection.RepackagingDetectionResult {
    public *;
}

-keep public class lk.paymedia.pmss.appshield.detection.TamperDetectionResult {
    public *;
}

# ---------- Protection utilities: keep public API ----------

-keep public class lk.paymedia.pmss.appshield.protection.StringEncryptor {
    public *;
}

# ---------- Obfuscate detection internals ----------
# Internal detection methods (checkFridaPort, checkProcessMaps, etc.)
# are intentionally NOT kept, allowing R8 to obfuscate them.
# This makes it harder for attackers to identify and bypass detection logic.

# ---------- Kotlin metadata ----------

-keep class kotlin.Metadata { *; }

-keepclassmembers class **$WhenMappings {
    <fields>;
}

-keepclassmembers class kotlin.Lazy {
    public *;
}

# ---------- Coroutines ----------

-keepnames class kotlinx.coroutines.internal.MainDispatcherFactory {}
-keepnames class kotlinx.coroutines.CoroutineExceptionHandler {}

-keepclassmembers class kotlinx.coroutines.** {
    volatile <fields>;
}

# ---------- Anti-reverse-engineering ----------

# Repackage all internal classes into short, meaningless package
-repackageclasses 'p'
-allowaccessmodification

# Optimize aggressively
-optimizationpasses 5

# Remove source file and line number info
-renamesourcefileattribute ''
-keepattributes Exceptions,InnerClasses,Signature

# Strip verbose logging in release builds
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
}

# Reflection-based detection: detectors use Class.forName() to check
# for Xposed etc., but since we look for EXTERNAL classes (not our
# own), no keep rules are needed. Our detector objects will be
# obfuscated, which is desired.

# JDK desugaring
-dontwarn java.lang.invoke.StringConcatFactory
