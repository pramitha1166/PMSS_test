# ============================================================================
# Consumer ProGuard rules for PMSS Core module
#
# These rules are automatically applied when an app includes the PMSS Core
# AAR as a dependency. They ensure the SDK's public API is preserved while
# internal detection and enforcement logic remains obfuscated.
# ============================================================================

# Keep public API
-keep public class lk.paymedia.pmss.core.PMSS { public *; }
-keep public class lk.paymedia.pmss.core.PMSSConfig { public *; }
-keep public class lk.paymedia.pmss.core.PMSSConfig$Builder { public *; }
-keep public interface lk.paymedia.pmss.core.PMSSModule { public *; }
-keep public enum lk.paymedia.pmss.core.PMSSModuleType { *; }
-keep public class lk.paymedia.pmss.core.models.** { public *; }

# Keep enums
-keepclassmembers enum lk.paymedia.pmss.core.models.** {
    <fields>;
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

# Keep policy public API
-keep public class lk.paymedia.pmss.core.policy.PolicyEngine { public *; }
-keep public class lk.paymedia.pmss.core.policy.PolicyConfig { public *; }
-keep public class lk.paymedia.pmss.core.policy.PolicyConfig$* { public *; }

# Keep event and config public API
-keep public class lk.paymedia.pmss.core.event.EventReporter { public *; }
-keep public class lk.paymedia.pmss.core.config.ConfigManager { public *; }

# Keep public security API (but NOT internals)
-keep public class lk.paymedia.pmss.core.security.IntegrityChecker { public *; }
-keep public class lk.paymedia.pmss.core.security.IntegrityChecker$IntegrityResult { public *; }
-keep public class lk.paymedia.pmss.core.security.IntegrityChecker$IntegrityStatus { *; }

# Moshi adapters
-keep class lk.paymedia.pmss.core.**JsonAdapter { <init>(...); <fields>; }
-keepclassmembers class * { @com.squareup.moshi.Json <fields>; }

# Anti-RE: repackage internal classes
-repackageclasses 'p'
-allowaccessmodification
