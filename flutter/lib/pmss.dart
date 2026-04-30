/// PayMedia Mobile Security Suite - Flutter Plugin
///
/// Wraps the native PMSS SDKs (Kotlin/Swift) providing comprehensive
/// mobile app security: threat detection, device attestation, policy
/// enforcement, and real-time threat event streaming.
///
/// ## Quick Start
///
/// ```dart
/// import 'package:pmss/pmss.dart';
///
/// // Initialize with activation token (from PMSS Console)
/// await PMSS.instance.init(activationToken: 'eyJ...');
///
/// // Listen for threat events
/// PMSS.instance.onThreat.listen((event) {
///   print('Threat: ${event.threatClass} (${event.severity})');
/// });
///
/// // Check app integrity
/// final hash = await PMSS.instance.getAppHash();
/// ```
library pmss;

export 'models/exports.dart';
export 'pmss_platform_interface.dart';

import 'pmss_platform_interface.dart';
import 'models/exports.dart';

/// The main entry point for the PMSS Flutter SDK.
///
/// Use [PMSS.instance] to access the singleton. Call [init] before
/// using any other method.
///
/// All detection logic runs in the native layer (Kotlin/Swift).
/// This plugin provides a thin Dart bridge via platform channels.
class PMSS {
  PMSS._();

  /// Singleton instance.
  static final PMSS instance = PMSS._();

  bool _initialized = false;

  /// Whether the SDK has been initialized.
  bool get isInitialized => _initialized;

  /// Initialize PMSS with an activation token from the PMSS Console.
  ///
  /// The token contains the app ID, licensed modules, config URL,
  /// and environment — all parsed automatically by the native SDK.
  ///
  /// ```dart
  /// await PMSS.instance.init(activationToken: 'eyJ...');
  /// ```
  ///
  /// Throws [PlatformException] if the token is invalid.
  Future<void> init({required String activationToken}) async {
    await PMSSPlatform.instance.init(activationToken: activationToken);
    _initialized = true;
  }

  /// Initialize PMSS with explicit configuration.
  ///
  /// Use this when you don't have an activation token (e.g., dev/testing).
  ///
  /// ```dart
  /// await PMSS.instance.initWithConfig(
  ///   appId: 'com.bank.app',
  ///   apiKey: 'your-api-key',
  ///   modules: {PMSSModule.appShield, PMSSModule.deviceShield},
  ///   environment: PMSSEnvironment.dev,
  /// );
  /// ```
  Future<void> initWithConfig({
    required String appId,
    required String apiKey,
    String? configUrl,
    required Set<PMSSModule> modules,
    PMSSEnvironment environment = PMSSEnvironment.production,
  }) async {
    await PMSSPlatform.instance.initWithConfig(
      appId: appId,
      apiKey: apiKey,
      configUrl: configUrl,
      modules: modules,
      environment: environment,
    );
    _initialized = true;
  }

  /// Stream of threat events detected by the native SDK.
  ///
  /// Subscribe to this stream to receive real-time notifications when
  /// any PMSS module detects a security threat.
  ///
  /// ```dart
  /// PMSS.instance.onThreat.listen((event) {
  ///   if (event.severity == Severity.critical) {
  ///     // Handle critical threat
  ///   }
  /// });
  /// ```
  ///
  /// The stream is broadcast — multiple listeners are supported.
  Stream<ThreatEvent> get onThreat => PMSSPlatform.instance.onThreat;

  /// Returns the current session risk level.
  ///
  /// Risk levels: [RiskLevel.trusted], [RiskLevel.moderate],
  /// [RiskLevel.low], [RiskLevel.untrusted].
  Future<RiskLevel> getRiskLevel() => PMSSPlatform.instance.getRiskLevel();

  /// Returns the current session risk score (0-100).
  ///
  /// 100 = fully trusted, 0 = completely untrusted.
  Future<int> getRiskScore() => PMSSPlatform.instance.getRiskScore();

  /// Returns a deterministic SHA-256 hash of the installed app binary.
  ///
  /// Same app version on any device = same hash. Modified/repackaged
  /// app = different hash. Returns `null` if a critical component
  /// couldn't be read (indicates tampering).
  ///
  /// Use this for server-side tamper verification.
  Future<String?> getAppHash() => PMSSPlatform.instance.getAppHash();

  /// Returns the SHA-256 device fingerprint hash.
  ///
  /// One-way hash — cannot be reversed to identify the device.
  Future<String> getDeviceHash() => PMSSPlatform.instance.getDeviceHash();

  /// Notify the SDK that the app has resumed (Android only).
  ///
  /// Call from [WidgetsBindingObserver.didChangeAppLifecycleState]
  /// when [AppLifecycleState.resumed] is received. On iOS, lifecycle
  /// is handled automatically via NotificationCenter.
  Future<void> onResume() => PMSSPlatform.instance.onResume();

  /// Notify the SDK that the app has paused (Android only).
  ///
  /// Call from [WidgetsBindingObserver.didChangeAppLifecycleState]
  /// when [AppLifecycleState.paused] is received.
  Future<void> onPause() => PMSSPlatform.instance.onPause();

  /// Shuts down the SDK and releases all resources.
  ///
  /// After calling this, [init] must be called again to restart.
  Future<void> shutdown() async {
    await PMSSPlatform.instance.shutdown();
    _initialized = false;
  }
}
