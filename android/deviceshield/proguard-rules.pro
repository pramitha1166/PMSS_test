# ProGuard rules for PMSS DeviceShield module.
#
# Preserves public API surface so that integrators can reference
# DeviceShield classes from their own obfuscated builds.

# Keep public module entry points
-keep class lk.paymedia.pmss.deviceshield.DeviceShieldModule { *; }
-keep class lk.paymedia.pmss.deviceshield.DeviceShieldConfig { *; }

# Keep result data classes used in public API
-keep class lk.paymedia.pmss.deviceshield.scoring.DeviceTrustResult { *; }
-keep class lk.paymedia.pmss.deviceshield.scoring.SignalScore { *; }

# Keep detection result classes (public API only)
-keep class lk.paymedia.pmss.deviceshield.detection.*Result { public *; }

# Keep attestation result classes
-keep class lk.paymedia.pmss.deviceshield.attestation.PlayIntegrityResult { public *; }

# ---------- JNI native methods ----------

# Only keep native method signatures — everything else gets obfuscated
-keepclassmembers class lk.paymedia.pmss.deviceshield.detection.NativeRootDetector {
    private native *** nativeProbe(...);
    private native *** nativeAttest(...);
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

# JDK desugaring
-dontwarn java.lang.invoke.StringConcatFactory
