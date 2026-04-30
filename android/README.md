# PMSS Android SDK — Integration Guide

PayMedia Mobile Security Suite (PMSS) is a modular Android SDK that detects and responds to runtime security threats in banking and financial applications.

## Requirements

- Android 8.0+ (API 26)
- Kotlin 2.x
- Java 17
- Gradle 8.x

## Modules

| Module | Gradle ID | Purpose |
|--------|-----------|---------|
| **Core** | `:core` | Shared types, policy engine, event system, crypto |
| **AppShield** | `:appshield` | Frida, Xposed, debugger, emulator, repackaging, tampering |
| **OverlayShield** | `:overlayshield` | Overlays, accessibility abuse, tapjacking, screen recording, keyboards |
| **RATShield** | `:ratshield` | Known RAT apps, C2 traffic, remote desktop, device admin abuse |
| **DeviceShield** | `:deviceshield` | Root detection (17 signals), OS version, screen lock, Play Integrity |

## Quick Start

### 1. Add Dependencies

For local development, include PMSS modules as project dependencies:

```kotlin
// app/build.gradle.kts
dependencies {
    implementation(project(":core"))
    implementation(project(":appshield"))
    implementation(project(":overlayshield"))
    implementation(project(":ratshield"))
    implementation(project(":deviceshield"))
}
```

### 2. Initialize in Application Class

```kotlin
class MyApplication : Application() {
    override fun onCreate() {
        super.onCreate()

        PMSS.init(this) {
            appId = "com.example.mybank"
            offlineMode = true                          // No backend required
            environment = PMSSConfig.Environment.DEV    // DEV | STAGING | PRODUCTION
            modules = setOf(
                PMSSModuleType.APPSHIELD,
                PMSSModuleType.OVERLAYSHIELD,
                PMSSModuleType.RATSHIELD,
                PMSSModuleType.DEVICESHIELD
            )
            onThreat = { event ->
                // Called on Main thread for every detected threat
                Log.w("PMSS", "${event.threatClass} | ${event.severity} | ${event.actionTaken}")
            }
        }

        // Register modules — order does not matter
        PMSS.registerModule(AppShieldModule())
        PMSS.registerModule(OverlayShieldModule())
        PMSS.registerModule(RATShieldModule())
        PMSS.registerModule(DeviceShieldModule())
    }
}
```

### 3. Forward Activity Lifecycle

```kotlin
class MainActivity : AppCompatActivity() {
    override fun onResume() {
        super.onResume()
        PMSS.onResume(this)   // Enables overlay/tapjacking protection
    }

    override fun onPause() {
        super.onPause()
        PMSS.onPause(this)
    }

    override fun onDestroy() {
        super.onDestroy()
        PMSS.onDestroy(this)  // Cleans up secure window flags
    }
}
```

### 4. Query Risk Score

```kotlin
val riskScore = PMSS.getSessionRiskScore()   // 0-100 (100 = trusted)
val riskLevel = PMSS.getSessionRiskLevel()   // TRUSTED | MODERATE | LOW | UNTRUSTED
```

## Configuration Reference

### PMSSConfig

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `appId` | String | — | **Required.** Application identifier. |
| `offlineMode` | Boolean | `false` | When `true`, SDK works locally without backend. |
| `apiKey` | String | — | Required when `offlineMode = false`. |
| `configUrl` | String | PayMedia URL | Backend config endpoint. |
| `environment` | Environment | `PRODUCTION` | Controls log verbosity. |
| `modules` | Set | — | **Required.** Which shields to activate. |
| `onThreat` | Lambda | `null` | Callback for every threat detection. |

### Module Configs

Each module accepts an optional config object:

```kotlin
PMSS.registerModule(AppShieldModule(AppShieldConfig(
    enableFridaDetection = true,
    enableXposedDetection = true,
    enableDebuggerDetection = true,
    enableEmulatorDetection = true,
    enableRepackagingDetection = true,
    enableTamperDetection = true,
    scanIntervalMs = 10_000L
)))

PMSS.registerModule(OverlayShieldModule(OverlayShieldConfig(
    enableOverlayDetection = true,
    enableAccessibilityDetection = true,
    enableTapjackingProtection = true,
    enableScreenRecordingDetection = true,
    enableKeyboardDetection = true,
    trustedKeyboardPackages = setOf("com.google.android.inputmethod.latin")
)))

PMSS.registerModule(RATShieldModule(RATShieldConfig(
    enableKnownRATDetection = true,
    enableC2TrafficMonitoring = true,
    enableRemoteDesktopDetection = true,
    enableDeviceAdminDetection = true,
    enableNotificationListenerDetection = true
)))

PMSS.registerModule(DeviceShieldModule(DeviceShieldConfig(
    enablePlayIntegrity = false,     // Requires Google Cloud project
    scoreRefreshIntervalMs = 30_000L
)))
```

## Threat Event Model

Every detection produces a `ThreatEvent` delivered via the `onThreat` callback:

| Field | Type | Description |
|-------|------|-------------|
| `eventId` | UUID | Unique event ID |
| `timestamp` | ISO-8601 | Detection time |
| `threatClass` | ThreatClass | e.g. `ROOT_DETECTED`, `FRIDA_DETECTED` |
| `severity` | Severity | `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `actionTaken` | PMSSAction | `ALLOW`, `REPORT`, `WARN`, `BLOCK`, `KILL` |
| `offenderPkg` | String? | Offending package name (if applicable) |
| `riskScore` | Int | Session risk score at time of detection |
| `hmacSha256` | String | HMAC-SHA256 signature over event payload |

## Policy Actions

The policy engine determines what action to take for each threat:

| Action | Behavior |
|--------|----------|
| `ALLOW` | Permit silently |
| `REPORT` | Permit; queue event for backend |
| `WARN` | Show warning; queue event |
| `BLOCK` | Block operation; queue event |
| `KILL` | Terminate app immediately |

Default actions are built-in (e.g. `KILL` for Frida/Xposed, `BLOCK` for root, `WARN` for overlays). Override via backend policy config or `PolicyEngine.updatePolicy()`.

## Threat Classes by Module

### AppShield
`FRIDA_DETECTED`, `XPOSED_DETECTED`, `DEBUGGER_ATTACHED`, `EMULATOR_DETECTED`, `APP_SIGNATURE_MISMATCH`, `BINARY_TAMPERED`

### OverlayShield
`OVERLAY_DETECTED`, `ACCESSIBILITY_ABUSE`, `TAPJACKING`, `SCREEN_RECORDING`, `CUSTOM_KEYBOARD`

### RATShield
`KNOWN_RAT_INSTALLED`, `ACCESSIBILITY_RAT`, `C2_TRAFFIC`, `PROCESS_INJECTION`, `REMOTE_DESKTOP_ACTIVE`, `DEVICE_ADMIN_ABUSE`, `SUSPICIOUS_PERMISSIONS`, `NOTIFICATION_LISTENER_ABUSE`

### DeviceShield
`ROOT_DETECTED`, `OS_OUTDATED`, `SIDELOADED_APP`, `NO_SCREEN_LOCK`, `DEVELOPER_OPTIONS`, `NO_HSM`, `INSECURE_NETWORK`

## ProGuard / R8

Consumer ProGuard rules are bundled with each AAR. No manual ProGuard configuration is needed — the SDK's public API is automatically kept.

## Offline Mode

When `offlineMode = true`:
- No backend connectivity required
- Events are signed and queued locally (not flushed to network)
- Built-in default policy is used for all threat evaluations
- `onThreat` callback still fires for every detection
- Risk score is computed locally

## Building

```bash
cd android/
./gradlew assembleDebug       # Build all modules
./gradlew testDebugUnitTest   # Run unit tests (322 tests)
./gradlew assembleRelease     # Build release AARs with R8
```

## Sample App

The `sample-app` module demonstrates full SDK integration. Install it on a device/emulator:

```bash
./gradlew :sample-app:installDebug
```

The sample app shows:
- Real-time risk score and risk level
- Live threat detection log
- Manual score refresh

## Architecture

```
PMSS.init()
  ├── SecureKeyStore (HMAC keys, hardware-backed)
  ├── DeviceFingerprint (SHA-256 device hash)
  ├── PolicyEngine (threat → action mapping)
  ├── EventReporter (sign, queue, deliver)
  └── ConfigManager (policy refresh)

registerModule()
  ├── AppShieldModule → 6 detectors
  ├── OverlayShieldModule → 5 detectors
  ├── RATShieldModule → 7 detectors
  └── DeviceShieldModule → 10 signal evaluators
```

## Security Properties

- **Event integrity**: HMAC-SHA256 signed before transmission
- **Device binding**: SHA-256 device fingerprint
- **Hardware-backed keys**: Android Keystore (StrongBox if available)
- **Thread-safe**: All public APIs use atomic operations
- **Privacy**: No PII in events; device/session hashes are one-way
