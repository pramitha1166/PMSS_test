Pod::Spec.new do |s|
  s.name             = 'PMSS'
  s.version          = '1.0.0'
  s.summary          = 'PayMedia Mobile Security Suite - Comprehensive mobile app security for iOS.'
  s.description      = <<-DESC
    PayMedia Mobile Security Suite (PMSS) provides a modular, layered security
    framework for iOS applications. It includes real-time threat detection,
    policy-driven response, integrity verification, secure key management,
    and telemetry reporting. Modules include AppShield, OverlayShield,
    RATShield, DeviceShield, CryptoShield, AuthShield, BiometricShield,
    and an Orchestration layer.
  DESC

  s.homepage         = 'https://github.com/nicholaskubo/PMSS'
  s.license          = { :type => 'Proprietary', :file => 'LICENSE' }
  s.author           = { 'PayMedia' => 'security@paymedia.com' }
  s.source           = { :git => 'https://github.com/nicholaskubo/PMSS.git', :tag => s.version.to_s }

  s.ios.deployment_target = '14.0'
  s.swift_versions        = ['5.9', '5.10']

  # Default subspec includes Core only
  s.default_subspecs = ['Core']

  # MARK: - Core

  s.subspec 'Core' do |core|
    core.source_files = 'Sources/Core/**/*.swift'
    core.frameworks   = 'Foundation', 'Security', 'CryptoKit', 'Combine', 'UIKit'
  end

  # MARK: - AppShield

  s.subspec 'AppShield' do |m|
    m.source_files = 'Sources/AppShield/**/*.swift'
    m.dependency 'PMSS/Core'
  end

  # MARK: - OverlayShield

  s.subspec 'OverlayShield' do |m|
    m.source_files = 'Sources/OverlayShield/**/*.swift'
    m.dependency 'PMSS/Core'
  end

  # MARK: - RATShield

  s.subspec 'RATShield' do |m|
    m.source_files = 'Sources/RATShield/**/*.swift'
    m.dependency 'PMSS/Core'
  end

  # MARK: - DeviceShield

  s.subspec 'DeviceShield' do |m|
    m.source_files = 'Sources/DeviceShield/**/*.swift'
    m.dependency 'PMSS/Core'
  end

  # MARK: - CryptoShield

  s.subspec 'CryptoShield' do |m|
    m.source_files = 'Sources/CryptoShield/**/*.swift'
    m.dependency 'PMSS/Core'
  end

  # MARK: - AuthShield

  s.subspec 'AuthShield' do |m|
    m.source_files = 'Sources/AuthShield/**/*.swift'
    m.dependency 'PMSS/Core'
  end

  # MARK: - BiometricShield

  s.subspec 'BiometricShield' do |m|
    m.source_files = 'Sources/BiometricShield/**/*.swift'
    m.dependency 'PMSS/Core'
  end

  # MARK: - Orchestration

  s.subspec 'Orchestration' do |m|
    m.source_files = 'Sources/Orchestration/**/*.swift'
    m.dependency 'PMSS/Core'
    m.dependency 'PMSS/AppShield'
    m.dependency 'PMSS/OverlayShield'
    m.dependency 'PMSS/RATShield'
    m.dependency 'PMSS/DeviceShield'
    m.dependency 'PMSS/CryptoShield'
    m.dependency 'PMSS/AuthShield'
    m.dependency 'PMSS/BiometricShield'
  end
end
