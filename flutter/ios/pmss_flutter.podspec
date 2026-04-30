Pod::Spec.new do |s|
  s.name             = 'pmss_flutter'
  s.version          = '1.0.0'
  s.summary          = 'PayMedia Mobile Security Suite - Flutter Plugin (iOS)'
  s.description      = 'iOS platform implementation for the PMSS Flutter plugin. Bridges Flutter to the native PMSS Swift SDK.'
  s.homepage         = 'https://paymedia.lk'
  s.license          = { :type => 'Proprietary', :file => '../LICENSE' }
  s.author           = { 'PayMedia' => 'engineering@paymedia.lk' }
  s.source           = { :path => '.' }
  s.source_files     = 'Classes/**/*'
  s.dependency 'Flutter'
  s.platform         = :ios, '16.0'
  s.swift_version    = '5.9'

  # Pre-built PMSS native SDK (compiled + stripped, no source code)
  s.vendored_frameworks = 'Frameworks/PMSS.xcframework'

  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'EXCLUDED_ARCHS[sdk=iphonesimulator*]' => 'i386'
  }
end
