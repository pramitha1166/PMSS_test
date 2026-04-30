import 'enums.dart';

/// A security threat event detected by the PMSS SDK.
///
/// Contains all context about the threat: what was detected, how severe it is,
/// what action was taken, and metadata about the device and session.
class ThreatEvent {
  /// Unique event identifier (UUID v4).
  final String eventId;

  /// When the event was detected (ISO-8601).
  final String timestamp;

  /// The module that detected this threat.
  final PMSSModule module;

  /// Classification of the threat.
  final ThreatClass threatClass;

  /// Severity of the threat.
  final Severity severity;

  /// Policy action taken in response.
  final PMSSAction actionTaken;

  /// OS platform ("android" or "ios").
  final String osPlatform;

  /// OS version string.
  final String osVersion;

  /// PMSS SDK version.
  final String sdkVersion;

  /// Package/bundle ID of the offending app (if applicable).
  final String? offenderPkg;

  /// Session risk score at event time (0-100).
  final int riskScore;

  const ThreatEvent({
    required this.eventId,
    required this.timestamp,
    required this.module,
    required this.threatClass,
    required this.severity,
    required this.actionTaken,
    required this.osPlatform,
    required this.osVersion,
    required this.sdkVersion,
    this.offenderPkg,
    required this.riskScore,
  });

  /// Creates a ThreatEvent from a native platform channel map.
  factory ThreatEvent.fromMap(Map<String, dynamic> map) {
    return ThreatEvent(
      eventId: map['event_id'] as String? ?? '',
      timestamp: map['timestamp'] as String? ?? '',
      module: PMSSModule.fromString(map['module'] as String? ?? ''),
      threatClass: ThreatClass.fromString(map['threat_class'] as String? ?? ''),
      severity: Severity.fromString(map['severity'] as String? ?? ''),
      actionTaken: PMSSAction.fromString(map['action_taken'] as String? ?? ''),
      osPlatform: map['os_platform'] as String? ?? '',
      osVersion: map['os_version'] as String? ?? '',
      sdkVersion: map['sdk_version'] as String? ?? '',
      offenderPkg: map['offender_pkg'] as String?,
      riskScore: map['risk_score'] as int? ?? 0,
    );
  }

  Map<String, dynamic> toMap() => {
        'event_id': eventId,
        'timestamp': timestamp,
        'module': module.name,
        'threat_class': threatClass.name,
        'severity': severity.name,
        'action_taken': actionTaken.name,
        'os_platform': osPlatform,
        'os_version': osVersion,
        'sdk_version': sdkVersion,
        'offender_pkg': offenderPkg,
        'risk_score': riskScore,
      };

  @override
  String toString() =>
      'ThreatEvent($threatClass, severity=$severity, action=$actionTaken, risk=$riskScore)';
}
