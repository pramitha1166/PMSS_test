# ============================================================================
# Consumer ProGuard rules for PMSS AppShield module
#
# Only the public API surface is kept. All detection logic (EmulatorDetector,
# FridaDetector, etc.) is intentionally obfuscated to impede reverse
# engineering of the security checks.
# ============================================================================

# Keep public module entry point
-keep public class lk.paymedia.pmss.appshield.AppShieldModule { public *; }
-keep public class lk.paymedia.pmss.appshield.AppShieldConfig { public *; }
-keep public class lk.paymedia.pmss.appshield.AppShieldConfig$Companion { public *; }

# Keep result data classes (public API)
-keep public class lk.paymedia.pmss.appshield.detection.*Result { public *; }

# Keep StringEncryptor public API (consumers may use it)
-keep public class lk.paymedia.pmss.appshield.protection.StringEncryptor { public *; }

# Anti-RE: repackage detection internals
-repackageclasses 'p'
-allowaccessmodification
