# ============================================================================
# Consumer ProGuard rules for PMSS DeviceShield module
#
# Only the public API surface is kept. All detection logic (RootDetector,
# etc.) is intentionally obfuscated to impede reverse engineering.
# ============================================================================

# Keep public module entry point
-keep public class lk.paymedia.pmss.deviceshield.DeviceShieldModule { public *; }
-keep public class lk.paymedia.pmss.deviceshield.DeviceShieldConfig { public *; }

# Keep result data classes (public API)
-keep public class lk.paymedia.pmss.deviceshield.scoring.DeviceTrustResult { public *; }
-keep public class lk.paymedia.pmss.deviceshield.scoring.SignalScore { public *; }
-keep public class lk.paymedia.pmss.deviceshield.detection.*Result { public *; }

# Keep only JNI native methods — class/field names get obfuscated
-keepclassmembers class lk.paymedia.pmss.deviceshield.detection.NativeRootDetector {
    private native *** nativeProbe(...);
    private native *** nativeAttest(...);
}

# Anti-RE: repackage detection internals
-repackageclasses 'p'
-allowaccessmodification
