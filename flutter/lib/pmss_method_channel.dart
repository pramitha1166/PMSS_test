import 'dart:async';
import 'package:flutter/services.dart';
import 'pmss_platform_interface.dart';
import 'models/exports.dart';

/// MethodChannel-based implementation of the PMSS platform interface.
///
/// Bridges Dart calls to the native PMSS SDKs (Kotlin on Android, Swift on iOS)
/// via a single MethodChannel for request/response and an EventChannel for
/// streaming threat events.
class MethodChannelPMSS extends PMSSPlatform {
  static const _methodChannel = MethodChannel('lk.paymedia.pmss/methods');
  static const _eventChannel = EventChannel('lk.paymedia.pmss/threat_events');

  /// Cached threat event stream (broadcast).
  Stream<ThreatEvent>? _threatStream;

  @override
  Future<void> init({required String activationToken}) async {
    await _methodChannel.invokeMethod('pmss_init', {
      'activation_token': activationToken,
    });
  }

  @override
  Future<void> initWithConfig({
    required String appId,
    required String apiKey,
    String? configUrl,
    required Set<PMSSModule> modules,
    PMSSEnvironment environment = PMSSEnvironment.production,
  }) async {
    await _methodChannel.invokeMethod('pmss_initWithConfig', {
      'app_id': appId,
      'api_key': apiKey,
      'config_url': configUrl,
      'modules': modules.map((m) => m.nativeName).toList(),
      'environment': environment.name,
    });
  }

  @override
  Stream<ThreatEvent> get onThreat {
    _threatStream ??= _eventChannel
        .receiveBroadcastStream()
        .map((event) => ThreatEvent.fromMap(
              Map<String, dynamic>.from(event as Map),
            ));
    return _threatStream!;
  }

  @override
  Future<RiskLevel> getRiskLevel() async {
    final result = await _methodChannel.invokeMethod<String>('pmss_getRiskLevel');
    return RiskLevel.fromString(result ?? 'untrusted');
  }

  @override
  Future<int> getRiskScore() async {
    final result = await _methodChannel.invokeMethod<int>('pmss_getRiskScore');
    return result ?? 0;
  }

  @override
  Future<String?> getAppHash() async {
    return await _methodChannel.invokeMethod<String?>('pmss_getAppHash');
  }

  @override
  Future<String> getDeviceHash() async {
    final result = await _methodChannel.invokeMethod<String>('pmss_getDeviceHash');
    return result ?? '';
  }

  @override
  Future<void> onResume() async {
    await _methodChannel.invokeMethod('pmss_onResume');
  }

  @override
  Future<void> onPause() async {
    await _methodChannel.invokeMethod('pmss_onPause');
  }

  @override
  Future<void> shutdown() async {
    await _methodChannel.invokeMethod('pmss_shutdown');
  }
}
