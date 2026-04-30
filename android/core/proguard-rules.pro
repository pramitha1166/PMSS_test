# ============================================================================
# ProGuard / R8 rules for PMSS Core module
#
# Public API classes are kept so consuming apps and SDK modules can reference
# them. Internal implementation details are obfuscated for security.
# ============================================================================

# ---------- Public API: keep all public / protected members ----------

-keep public class lk.paymedia.pmss.core.PMSS {
    public *;
}

-keep public class lk.paymedia.pmss.core.PMSSConfig {
    public *;
}

-keep public class lk.paymedia.pmss.core.PMSSConfig$Builder {
    public *;
}

-keep public interface lk.paymedia.pmss.core.PMSSModule {
    public *;
}

-keep public enum lk.paymedia.pmss.core.PMSSModuleType {
    public *;
}

# ---------- Models: keep all model classes for serialization ----------

-keep public class lk.paymedia.pmss.core.models.** {
    public *;
}

# ---------- Enums: keep all enum members ----------

-keepclassmembers enum lk.paymedia.pmss.core.models.** {
    <fields>;
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

-keepclassmembers enum lk.paymedia.pmss.core.PMSSModuleType {
    <fields>;
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

# ---------- Policy: keep public policy interfaces ----------

-keep public class lk.paymedia.pmss.core.policy.PolicyEngine {
    public *;
}

-keep public class lk.paymedia.pmss.core.policy.PolicyConfig {
    public *;
}

-keep public class lk.paymedia.pmss.core.policy.PolicyConfig$* {
    public *;
}

# ---------- Event: keep public event interfaces ----------

-keep public class lk.paymedia.pmss.core.event.EventReporter {
    public *;
}

# ---------- Config: keep public config interfaces ----------

-keep public class lk.paymedia.pmss.core.config.ConfigManager {
    public *;
}

# ---------- Security: keep public security interfaces ----------

-keep public class lk.paymedia.pmss.core.security.IntegrityChecker {
    public *;
}

-keep public class lk.paymedia.pmss.core.security.IntegrityChecker$IntegrityResult {
    public *;
}

-keep public class lk.paymedia.pmss.core.security.SecureKeyStore {
    public *;
}

-keep public class lk.paymedia.pmss.core.security.DeviceFingerprint {
    public *;
}

# ---------- Util: keep public logger for SDK consumers ----------

-keep public class lk.paymedia.pmss.core.util.PMSSLogger {
    public *;
}

# ---------- Moshi JSON adapters ----------

-keep class lk.paymedia.pmss.core.**JsonAdapter {
    <init>(...);
    <fields>;
}

-keepclassmembers class * {
    @com.squareup.moshi.Json <fields>;
}

-keep @com.squareup.moshi.JsonQualifier @interface *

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

# ---------- OkHttp ----------

-dontwarn okhttp3.**
-dontwarn okio.**
-keep class okhttp3.** { *; }

# ---------- JDK / Desugaring ----------

-dontwarn java.lang.invoke.StringConcatFactory

# ---------- Security-sensitive: do not log or expose internals ----------

-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
}

# ---------- Anti-reverse-engineering: aggressive obfuscation ----------

# Repackage classes into a short, meaningless package to obscure SDK structure
-repackageclasses 'p'
-allowaccessmodification

# Optimize aggressively (R8 full mode)
-optimizationpasses 5
-optimizations !code/simplification/arithmetic,!code/simplification/cast,!field/*,!class/merging/*

# Remove source file names and line numbers from stack traces in release
-renamesourcefileattribute ''
-keepattributes Exceptions,InnerClasses,Signature,Deprecated,EnclosingMethod

# Obfuscate StringObfuscator internals (keep only public API)
-keep public class lk.paymedia.pmss.core.util.StringObfuscator {
    public static *** decList(java.lang.String);
    public static *** decStr(java.lang.String);
}

# ---------- Kill Switch ----------

-keep public class lk.paymedia.pmss.core.killswitch.KillSwitchVerifier {
    public *;
}

-keep public class lk.paymedia.pmss.core.killswitch.KillSwitchPayload {
    <fields>;
}

-keep public class lk.paymedia.pmss.core.killswitch.SignedKillSwitch {
    <fields>;
}

# ---------- Network ----------

-keep public interface lk.paymedia.pmss.core.network.SecureHttpClientProvider {
    public *;
}

# Do NOT keep enforcement internals — let R8 obfuscate them
# ActionEnforcer, PMSSBlockedActivity, ThreatMessages are internal

# Do NOT keep IntegrityChecker internals — private methods get obfuscated
# Only public API surface is kept (already declared above)
