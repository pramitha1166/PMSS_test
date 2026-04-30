# PMSS Flutter SDK — Integration Guide

**Version:** 1.0.0
**Platform Support:** Android 8.0+ (API 26) | iOS 16.0+
**Flutter:** 3.19.0+ | Dart 3.3.0+

---

## Table of Contents

1. [Overview](#1-overview)
2. [Prerequisites](#2-prerequisites)
3. [Installation](#3-installation)
4. [Quick Start](#4-quick-start)
5. [API Reference](#5-api-reference)
6. [Automatic Enforcement (Built-in UI)](#6-automatic-enforcement-built-in-ui)
7. [Threat Event Handling](#7-threat-event-handling)
8. [Lifecycle Management](#8-lifecycle-management)
9. [Server-Side Verification](#9-server-side-verification)
10. [Module Reference](#10-module-reference)
11. [Threat Class Reference](#11-threat-class-reference)
12. [Troubleshooting](#12-troubleshooting)
13. [Data Privacy & Compliance](#13-data-privacy--compliance)

---

## 1. Overview

The PMSS Flutter SDK provides comprehensive mobile app security by wrapping the native PMSS SDKs (Kotlin for Android, Swift for iOS). All threat detection runs natively — the Flutter plugin is a thin bridge that:

- Initializes the native SDK with your activation token
- Streams threat events in real-time to your Dart code
- Exposes security assessment APIs (risk level, app hash, device hash)
- Handles Android lifecycle forwarding automatically

---

## 2. Prerequisites

Before integrating, you need:

1. **Activation Token** — Generated when your app is registered in the PMSS Admin Console by the PayMedia security team
   - Request a token for your app by providing: app name, bundle/package ID, platform
   - You will receive tokens for each environment (sandbox/staging/prod)

2. **Flutter SDK** — Version 3.19.0 or higher

3. **Android:** minSdk 26 (Android 8.0), compileSdk 35

4. **iOS:** Deployment target iOS 16.0, Xcode latest stable

---

## 3. Installation

Add the PMSS plugin to your `pubspec.yaml`:

```yaml
dependencies:
  pmss:
    git:
      url: https://github.com/paymedia/pmss-flutter.git
      ref: main
```

Or for local development:

```yaml
dependencies:
  pmss:
    path: ../path/to/pmss/flutter
```

Then run:

```bash
flutter pub get
```

### Android Setup

No additional setup needed. The plugin includes all native PMSS modules.

**ProGuard:** Consumer rules are bundled — no manual ProGuard configuration required.

### iOS Setup

After `flutter pub get`, run:

```bash
cd ios && pod install
```

---

## 4. Quick Start

### Minimal Integration (3 lines)

```dart
import 'package:pmss/pmss.dart';

// In your app initialization (e.g., main.dart or splash screen):
void main() async {
  WidgetsFlutterBinding.ensureInitialized();
  
  // Initialize PMSS with your activation token
  await PMSS.instance.init(
    activationToken: 'eyJraWQiOiJwbXNzLXNpZ25pbmcta2V5...',
  );

  // Listen for threats (optional — the SDK enforces policies automatically)
  PMSS.instance.onThreat.listen((event) {
    debugPrint('PMSS Threat: ${event.threatClass} [${event.severity}] → ${event.actionTaken}');
  });

  runApp(const MyApp());
}
```

That's it. The SDK will:
- Parse the activation token to determine which modules to activate
- Fetch the latest security policy from the PMSS backend
- Start all detection modules (Frida, root, overlay, RAT, etc.)
- Report threat events to the backend automatically
- Enforce policy actions (WARN, BLOCK, KILL) as configured

### Full Integration (recommended)

```dart
import 'package:pmss/pmss.dart';

class MyApp extends StatefulWidget {
  const MyApp({super.key});
  @override
  State<MyApp> createState() => _MyAppState();
}

class _MyAppState extends State<MyApp> with WidgetsBindingObserver {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _initSecurity();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  // Forward lifecycle events to PMSS (Android only — iOS is automatic)
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    switch (state) {
      case AppLifecycleState.resumed:
        PMSS.instance.onResume();
      case AppLifecycleState.paused:
        PMSS.instance.onPause();
      default:
        break;
    }
  }

  Future<void> _initSecurity() async {
    await PMSS.instance.init(
      activationToken: const String.fromEnvironment('PMSS_TOKEN'),
    );

    // React to threats in your UI
    PMSS.instance.onThreat.listen((event) {
      if (event.actionTaken == PMSSAction.block) {
        // Show security warning dialog
        _showSecurityAlert(event);
      }
    });
  }

  void _showSecurityAlert(ThreatEvent event) {
    showDialog(
      context: context,
      barrierDismissible: false,
      builder: (_) => AlertDialog(
        title: const Text('Security Alert'),
        content: Text('A security threat was detected: ${event.threatClass.name}'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('OK'),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) => const MaterialApp(home: HomeScreen());
}
```

---

## 5. API Reference

### `PMSS.instance`

Singleton access to the SDK. All methods are called on this instance.

### Initialization

| Method | Description |
|--------|-------------|
| `init({required String activationToken})` | Initialize with activation token (recommended). The token encodes app ID, modules, config URL, and environment. |
| `initWithConfig({required String appId, required String apiKey, ...})` | Initialize with manual configuration. Use for dev/testing when you don't have a token. |
| `isInitialized` | `bool` — whether the SDK has been initialized. |
| `shutdown()` | Stops all modules and releases resources. Call `init()` again to restart. |

### Security Assessment

| Method | Returns | Description |
|--------|---------|-------------|
| `getRiskLevel()` | `Future<RiskLevel>` | Current session risk: `trusted`, `moderate`, `low`, `untrusted` |
| `getRiskScore()` | `Future<int>` | Numeric risk score 0-100 (100 = fully trusted) |
| `getAppHash()` | `Future<String?>` | SHA-256 hash of the app binary. Same APK/IPA = same hash. `null` = tampering detected. |
| `getDeviceHash()` | `Future<String>` | SHA-256 device fingerprint (one-way, privacy-safe) |

### Threat Stream

| Property | Type | Description |
|----------|------|-------------|
| `onThreat` | `Stream<ThreatEvent>` | Real-time stream of detected threats. Broadcast — supports multiple listeners. |

### Lifecycle

| Method | Description |
|--------|-------------|
| `onResume()` | Call when app resumes (Android only). Triggers re-scan of all detection checks. |
| `onPause()` | Call when app pauses (Android only). |

> **iOS Note:** Lifecycle is handled automatically via `NotificationCenter`. You don't need to call `onResume()`/`onPause()` on iOS.

---

## 6. Automatic Enforcement (Built-in UI)

**Important:** The PMSS SDK enforces security actions automatically. You do NOT need to build any enforcement UI — the SDK handles it natively before your Dart code receives the event.

### How It Works

When a threat is detected, the SDK:
1. Evaluates the security policy (fetched from the PMSS backend)
2. Determines the action: ALLOW, REPORT, WARN, BLOCK, or KILL
3. **Enforces the action immediately** in the native layer
4. *Then* notifies your Dart code via the `onThreat` stream (informational only)

Your code **cannot override, skip, or modify** the enforcement. The policy is controlled entirely by your security team via the PMSS Admin Console.

### WARN — Non-blocking Warning Dialog

Shown for medium-severity threats (emulator, overlay, custom keyboard, developer options).

```
┌─────────────────────────────────────┐
│  Screen Overlay Detected            │
│                                     │
│  Another app is drawing over this   │
│  app. This could be used to         │
│  intercept your input or show fake  │
│  content. Please close the overlay  │
│  app.                               │
│                                     │
│              [I Understand]         │
└─────────────────────────────────────┘
```

- User can dismiss and continue using the app
- One warning dialog at a time (no stacking)
- Threat-specific messages (each threat class has a unique title and description)

### BLOCK — Full-Screen Non-Dismissable Block Screen

Shown for high-severity threats (root/jailbreak, known RAT, repackaging, virtual space).

```
┌─────────────────────────────────────┐
│                                     │
│            🛡️                        │
│                                     │
│        Security Alert               │
│                                     │
│  This device has been rooted.       │
│  For your security, this app        │
│  cannot run on rooted devices.      │
│                                     │
│  Unroot your device or use an       │
│  unrooted device to run this app.   │
│                                     │
│  Severity: HIGH                     │
│                                     │
│         [ Close App ]               │
│                                     │
│       Protected by PMSS             │
└─────────────────────────────────────┘
```

- **Back button is disabled** — user cannot dismiss
- Only option is "Close App" which terminates the process
- Dark background with red accent styling
- Shows threat-specific description + actionable guidance text
- If the offending app is identified (e.g., a known RAT), its package name is shown

### KILL — Immediate Termination

Shown for critical threats (Frida, binary tampering, code injection).

- Brief toast: **"Security violation detected. App will close."**
- App process terminates after 500ms
- No dialog, no user interaction — immediate protection

### Enforcement Timing

```
Native SDK detects threat
    ↓
PolicyEngine evaluates → returns action
    ↓
ActionEnforcer executes (WARN dialog / BLOCK screen / KILL process)
    ↓  ← enforcement already happened
onThreat stream fires → your Dart code receives the event
```

By the time your `onThreat` listener receives a `BLOCK` event, the block screen is already showing. By the time you receive a `KILL` event, the app is already terminating. Your `onThreat` handler is for **logging and analytics**, not enforcement.

### Example Threat Messages

| Threat | Warning Title | Block Screen Message |
|--------|--------------|---------------------|
| Root detected | "Rooted Device Detected" | "This device has been rooted. For your security, this app cannot run on rooted devices." |
| Frida detected | "Code Injection Tool Detected" | "A code injection tool (Frida) has been detected. For your security, this app cannot continue running." |
| RAT installed | "Malicious App Detected" | "A potentially malicious app (com.example.rat) has been detected. Please uninstall it immediately." |
| Overlay attack | "Screen Overlay Detected" | "Another app is drawing over this app. This could be used to intercept your input." |
| Repackaging | "App Integrity Compromised" | "This app's integrity has been compromised. Please reinstall from the official store." |
| Screen recording | "Screen Recording Active" | "Screen recording or screen sharing is currently active. Your sensitive data may be visible." |

### What You Can Do in `onThreat`

Since enforcement is automatic, use `onThreat` for supplementary actions:

```dart
PMSS.instance.onThreat.listen((event) {
  // Log to your analytics
  analytics.logEvent('security_threat', {
    'threat': event.threatClass.name,
    'severity': event.severity.name,
    'action': event.actionTaken.name,
  });

  // Notify your backend (in addition to PMSS's own reporting)
  if (event.severity == Severity.critical) {
    yourApi.flagAccount(userId: currentUser.id, reason: event.threatClass.name);
  }
});
```

---

## 7. Threat Event Handling

Each `ThreatEvent` contains:

```dart
class ThreatEvent {
  final String eventId;         // Unique event ID (UUID)
  final String timestamp;       // ISO-8601 when detected
  final PMSSModule module;      // Which module detected it
  final ThreatClass threatClass;// What was detected
  final Severity severity;      // How severe (info → critical)
  final PMSSAction actionTaken; // What the SDK did (allow → kill)
  final String osPlatform;      // "android" or "ios"
  final String osVersion;       // e.g., "14" or "17.4"
  final String sdkVersion;      // PMSS SDK version
  final String? offenderPkg;    // Package of offending app (if applicable)
  final int riskScore;          // Session risk score at event time
}
```

### Example: Handling by severity

```dart
PMSS.instance.onThreat.listen((event) {
  switch (event.severity) {
    case Severity.critical:
      // Frida, binary tampering — app should exit
      _forceLogout();
    case Severity.high:
      // Root, debugger — warn user, restrict features
      _showWarning('Security risk detected');
    case Severity.medium:
      // Emulator, overlay — log and monitor
      _logToAnalytics(event);
    case Severity.low:
    case Severity.info:
      // Informational — no action needed
      break;
  }
});
```

### Example: Handling by action

```dart
PMSS.instance.onThreat.listen((event) {
  switch (event.actionTaken) {
    case PMSSAction.kill:
      // SDK is terminating the app
      break;
    case PMSSAction.block:
      // Operation was blocked — show error to user
      _showBlockedDialog(event);
    case PMSSAction.warn:
      // Non-blocking warning
      _showSnackbar('Security warning: ${event.threatClass.name}');
    case PMSSAction.report:
      // Reported to backend, no user action needed
      break;
    case PMSSAction.allow:
      // Allowed to proceed
      break;
  }
});
```

---

## 8. Lifecycle Management

### Android

Add `WidgetsBindingObserver` to your root widget and forward lifecycle events:

```dart
class _MyAppState extends State<MyApp> with WidgetsBindingObserver {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) PMSS.instance.onResume();
    if (state == AppLifecycleState.paused) PMSS.instance.onPause();
  }
}
```

**Why?** On resume, PMSS re-runs all detection checks to catch threats that appeared while the app was backgrounded (e.g., Frida was started, overlay was enabled).

### iOS

No action needed. The native iOS SDK registers for `UIApplication` notifications automatically.

---

## 9. Server-Side Verification

### App Hash Verification

Every API request from your app should include the app hash for server-side tamper detection:

```dart
// Get the deterministic app hash
final appHash = await PMSS.instance.getAppHash();

// Include in your API request headers
final response = await http.get(
  Uri.parse('https://api.yourbank.com/balance'),
  headers: {
    'Authorization': 'Bearer $userToken',
    'X-App-Hash': appHash ?? 'null',  // null = tampering detected
    'X-Device-Hash': await PMSS.instance.getDeviceHash(),
  },
);
```

**Server-side:** Compare `X-App-Hash` against the expected hash for this app version. Reject requests with mismatched or null hashes.

### Risk Score in Requests

```dart
final riskScore = await PMSS.instance.getRiskScore();

// Include in transaction requests for risk-based decisions
final response = await http.post(
  Uri.parse('https://api.yourbank.com/transfer'),
  headers: {
    'X-Risk-Score': riskScore.toString(),
  },
  body: transferData,
);
```

---

## 10. Module Reference

| Module | What it detects | Default severity |
|--------|----------------|-----------------|
| **AppShield** | Frida, Xposed/Substrate, debuggers, emulators, repackaging, binary tampering, symbol hooking | Critical–Medium |
| **DeviceShield** | Root/jailbreak (29+ checks with native syscalls), Play Integrity/App Attest, developer options, secure hardware | High–Low |
| **OverlayShield** | Overlay attacks, tapjacking, screen recording, AirPlay mirroring, malicious keyboards, accessibility abuse | High–Medium |
| **RATShield** | Known RAT families (SpyNote, Cerberus, DroidJack, etc.), C2 traffic patterns, remote desktop, accessibility RATs | Critical–Medium |
| **CryptoShield** | TLS enforcement (1.3 minimum), certificate pinning, cleartext traffic blocking, memory protection | High–Medium |

Modules are activated based on your activation token. You don't need to configure them individually.

---

## 11. Threat Class Reference

<details>
<summary>Click to expand full threat class list</summary>

| Threat Class | Module | Description |
|-------------|--------|-------------|
| `fridaDetected` | AppShield | Frida instrumentation framework detected |
| `xposedDetected` | AppShield | Xposed/Substrate hooking framework |
| `debuggerAttached` | AppShield | LLDB/GDB debugger attached |
| `appSignatureMismatch` | AppShield | App re-signed with different certificate |
| `emulatorDetected` | AppShield | Running on emulator/simulator |
| `binaryTampered` | AppShield | Executable binary modified |
| `symbolHookDetected` | AppShield | C function symbols hooked (fishhook) |
| `msHookDetected` | AppShield | MSHookFunction/Substrate patching |
| `overlayDetected` | OverlayShield | Overlay window above the app |
| `tapjacking` | OverlayShield | Touch events intercepted |
| `screenRecording` | OverlayShield | Screen being recorded/mirrored |
| `customKeyboard` | OverlayShield | Non-system keyboard active |
| `accessibilityAbuse` | OverlayShield | Accessibility services exploited |
| `knownRatInstalled` | RATShield | Known RAT application installed |
| `c2Traffic` | RATShield | C2 network traffic detected |
| `remoteDesktopActive` | RATShield | Remote control session active |
| `rootDetected` | DeviceShield | Device is rooted (Android) |
| `jailbreakDetected` | DeviceShield | Device is jailbroken (iOS) |
| `developerOptions` | DeviceShield | Developer options/USB debugging enabled |
| `osOutdated` | DeviceShield | OS version has known vulnerabilities |
| `noScreenLock` | DeviceShield | No passcode/biometric lock set |
| `playIntegrityFail` | DeviceShield | Google Play Integrity check failed |
| `appAttestFail` | DeviceShield | Apple App Attest validation failed |
| `tlsDowngrade` | CryptoShield | TLS protocol downgraded below 1.3 |
| `certPinFailure` | CryptoShield | Certificate pin validation failed |

</details>

---

## 12. Troubleshooting

| Issue | Solution |
|-------|----------|
| `PlatformException: INIT_FAILED` | Verify activation token is correct and not expired. SDK needs network on first launch (cached after). |
| Threat events not streaming | Ensure `onThreat.listen()` is called **after** `init()` completes. |
| Android build fails | Ensure PMSS AAR files are in `android/libs/`. Contact PayMedia for latest artifacts. |
| iOS build fails | Run `cd ios && pod install --repo-update`. Ensure deployment target is iOS 16.0+. |
| Block screen not showing | Ensure `PMSS.instance.onResume()` is called in your `WidgetsBindingObserver`. |

---

## 13. Data Privacy & Compliance

- **No PII** is collected or transmitted by the SDK
- **Device hash** is a one-way SHA-256 — cannot be reversed to identify the device
- **Event data** contains only threat metadata (module, severity, action) — no user data
- All data retention follows GDPR/CCPA requirements (configurable per tenant, default 90 days)
- All SDK-to-backend communication uses TLS 1.3 minimum with certificate pinning

---

## Support

- **Admin Console:** Contact your PayMedia security team for access
- **Engineering:** engineering@paymedia.lk
