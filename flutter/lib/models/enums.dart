/// Policy action taken by the SDK in response to a detected threat.
enum PMSSAction {
  allow,
  report,
  warn,
  block,
  kill;

  static PMSSAction fromString(String value) =>
      PMSSAction.values.firstWhere(
        (e) => e.name == value.toLowerCase(),
        orElse: () => PMSSAction.report,
      );
}

/// Severity level of a detected threat.
enum Severity {
  info,
  low,
  medium,
  high,
  critical;

  static Severity fromString(String value) =>
      Severity.values.firstWhere(
        (e) => e.name == value.toLowerCase(),
        orElse: () => Severity.info,
      );
}

/// Overall risk assessment of the current session.
enum RiskLevel {
  trusted,
  moderate,
  low,
  untrusted;

  static RiskLevel fromString(String value) =>
      RiskLevel.values.firstWhere(
        (e) => e.name == value.toLowerCase(),
        orElse: () => RiskLevel.untrusted,
      );
}

/// Security modules available in the PMSS SDK.
enum PMSSModule {
  appShield,
  overlayShield,
  ratShield,
  deviceShield,
  cryptoShield,
  authShield,
  biometricShield;

  String get nativeName => name.toUpperCase();

  static PMSSModule fromString(String value) =>
      PMSSModule.values.firstWhere(
        (e) => e.name.toLowerCase() == value.toLowerCase() ||
               e.nativeName == value.toUpperCase(),
        orElse: () => PMSSModule.appShield,
      );
}

/// SDK environment configuration.
enum PMSSEnvironment {
  production,
  staging,
  dev;

  static PMSSEnvironment fromString(String value) =>
      PMSSEnvironment.values.firstWhere(
        (e) => e.name == value.toLowerCase(),
        orElse: () => PMSSEnvironment.production,
      );
}

/// Classification of a detected security threat.
enum ThreatClass {
  // App Integrity
  fridaDetected,
  xposedDetected,
  debuggerAttached,
  appSignatureMismatch,
  emulatorDetected,
  binaryTampered,
  symbolHookDetected,
  msHookDetected,

  // Overlay / Screen
  overlayDetected,
  accessibilityAbuse,
  tapjacking,
  screenRecording,
  customKeyboard,

  // Remote Access
  knownRatInstalled,
  accessibilityRat,
  c2Traffic,
  processInjection,
  remoteDesktopActive,

  // Device Posture
  deviceAdminAbuse,
  suspiciousPermissions,
  rootDetected,
  jailbreakDetected,
  osOutdated,
  sideloadedApp,
  noScreenLock,
  developerOptions,
  noHsm,
  insecureNetwork,

  // Attestation / Crypto
  playIntegrityFail,
  appAttestFail,
  tlsDowngrade,
  certPinFailure,
  cleartextTraffic,

  // Authentication
  authFailure,
  credentialCompromised,
  replayAttack,
  biometricSpoof,
  behaviouralAnomaly,

  // SDK Lifecycle
  sdkKillSwitchActivated,

  // Unknown
  unknown;

  static ThreatClass fromString(String value) =>
      ThreatClass.values.firstWhere(
        (e) => e.name.toLowerCase() == value.toLowerCase().replaceAll('_', ''),
        orElse: () => ThreatClass.unknown,
      );
}
