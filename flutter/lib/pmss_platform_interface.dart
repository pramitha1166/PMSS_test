import 'package:plugin_platform_interface/plugin_platform_interface.dart';
import 'pmss_method_channel.dart';
import 'models/exports.dart';

/// Platform interface for the PMSS plugin.
///
/// Platform-specific implementations (Android/iOS) implement this contract
/// via MethodChannel. Can be replaced with a mock for testing.
abstract class PMSSPlatform extends PlatformInterface {
  PMSSPlatform() : super(token: _token);

  static final Object _token = Object();

  static PMSSPlatform _instance = MethodChannelPMSS();

  static PMSSPlatform get instance => _instance;

  static set instance(PMSSPlatform instance) {
    PlatformInterface.verifyToken(instance, _token);
    _instance = instance;
  }

  Future<void> init({required String activationToken}) {
    throw UnimplementedError('init() has not been implemented.');
  }

  Future<void> initWithConfig({
    required String appId,
    required String apiKey,
    String? configUrl,
    required Set<PMSSModule> modules,
    PMSSEnvironment environment = PMSSEnvironment.production,
  }) {
    throw UnimplementedError('initWithConfig() has not been implemented.');
  }

  Stream<ThreatEvent> get onThreat {
    throw UnimplementedError('onThreat has not been implemented.');
  }

  Future<RiskLevel> getRiskLevel() {
    throw UnimplementedError('getRiskLevel() has not been implemented.');
  }

  Future<int> getRiskScore() {
    throw UnimplementedError('getRiskScore() has not been implemented.');
  }

  Future<String?> getAppHash() {
    throw UnimplementedError('getAppHash() has not been implemented.');
  }

  Future<String> getDeviceHash() {
    throw UnimplementedError('getDeviceHash() has not been implemented.');
  }

  Future<void> onResume() {
    throw UnimplementedError('onResume() has not been implemented.');
  }

  Future<void> onPause() {
    throw UnimplementedError('onPause() has not been implemented.');
  }

  Future<void> shutdown() {
    throw UnimplementedError('shutdown() has not been implemented.');
  }
}
