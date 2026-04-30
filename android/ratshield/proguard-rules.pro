# ProGuard rules for the PMSS RATShield module.
#
# RATShield uses Moshi for JSON deserialization of the RAT signature database.
# These rules ensure that data classes and adapters are preserved through
# minification.

# Keep Moshi-serialised model classes used by RATSignatureDatabase
-keep class lk.paymedia.pmss.ratshield.db.RATSignature { *; }
-keep class lk.paymedia.pmss.ratshield.db.RATSignaturePayload { *; }

# Keep detection result data classes used by module consumers
-keep class lk.paymedia.pmss.ratshield.detection.** { *; }

# Keep the public API surface of RATShieldModule
-keep class lk.paymedia.pmss.ratshield.RATShieldModule { *; }
-keep class lk.paymedia.pmss.ratshield.RATShieldConfig { *; }

# JDK desugaring
-dontwarn java.lang.invoke.StringConcatFactory

-dontwarn lk.paymedia.pmss.core.config.SignatureUpdateHandler
