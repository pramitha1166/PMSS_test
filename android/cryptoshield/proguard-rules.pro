# ============================================================================
# ProGuard / R8 rules for PMSS CryptoShield module
#
# Public API classes are kept so consuming apps can reference them.
# Internal implementation details are obfuscated for security.
# ============================================================================

# ---------- Public API ----------

-keep public class lk.paymedia.pmss.cryptoshield.CryptoShieldModule {
    public *;
}

-keep public class lk.paymedia.pmss.cryptoshield.CryptoShieldConfig {
    public *;
}

-keep public class lk.paymedia.pmss.cryptoshield.CryptoShieldConfig$PinConfig {
    public *;
}

-keep public class lk.paymedia.pmss.cryptoshield.tls.TLSEnforcer {
    public *;
}

-keep public class lk.paymedia.pmss.cryptoshield.tls.CertificatePinManager {
    public *;
}

-keep public class lk.paymedia.pmss.cryptoshield.channel.SecureChannel {
    public *;
}

-keep public class lk.paymedia.pmss.cryptoshield.channel.KeyAgreement {
    public *;
}

-keep public class lk.paymedia.pmss.cryptoshield.storage.SecureStorage {
    public *;
}

-keep public class lk.paymedia.pmss.cryptoshield.storage.SecureDatabase {
    public *;
}

-keep public class lk.paymedia.pmss.cryptoshield.protection.MemoryProtector {
    public *;
}

-keep public class lk.paymedia.pmss.cryptoshield.protection.MemoryProtector$SecureCharArray {
    public *;
}

-keep public class lk.paymedia.pmss.cryptoshield.protection.NetworkSecurityConfigEnforcer {
    public *;
}

# ---------- SQLCipher ----------

-keep class net.sqlcipher.** { *; }
-dontwarn net.sqlcipher.**

# ---------- OkHttp ----------

-dontwarn okhttp3.**
-dontwarn okio.**
-keep class okhttp3.** { *; }

# ---------- AndroidX Security Crypto ----------

-keep class androidx.security.crypto.** { *; }

# ---------- Kotlin metadata ----------

-keep class kotlin.Metadata { *; }

-keepclassmembers class **$WhenMappings {
    <fields>;
}

# JDK desugaring
-dontwarn java.lang.invoke.StringConcatFactory
