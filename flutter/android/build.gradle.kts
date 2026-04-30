group = "lk.paymedia.pmss.flutter"
version = "1.0.0"

plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "lk.paymedia.pmss.flutter"
    compileSdk = 35

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    defaultConfig {
        minSdk = 24
    }
}

// PMSS native SDK AARs are distributed as a local Maven repository inside libs/.
// This is the reliable way to consume pre-built AARs in a Flutter plugin.
repositories {
    maven {
        url = uri("${project.projectDir}/libs")
    }
}

dependencies {
    // PMSS native SDK — pre-built release AARs (compiled binaries, no source code)
    implementation("lk.paymedia.pmss:core:1.0.0@aar")
    implementation("lk.paymedia.pmss:appshield:1.0.0@aar")
    implementation("lk.paymedia.pmss:deviceshield:1.0.0@aar")
    implementation("lk.paymedia.pmss:overlayshield:1.0.0@aar")
    implementation("lk.paymedia.pmss:ratshield:1.0.0@aar")

    // Required transitive dependencies (same versions the native SDK was built against)
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("com.squareup.moshi:moshi:1.15.1")
    implementation("com.squareup.moshi:moshi-kotlin:1.15.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation("androidx.security:security-crypto:1.1.0-alpha06")
    implementation("com.google.android.play:integrity:1.4.0")
}
