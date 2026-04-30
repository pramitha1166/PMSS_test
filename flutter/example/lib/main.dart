import 'dart:async';
import 'package:flutter/material.dart';
import 'package:pmss/pmss.dart';

void main() {
  runApp(const PMSSExampleApp());
}

class PMSSExampleApp extends StatelessWidget {
  const PMSSExampleApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'PMSS Example',
      theme: ThemeData(
        colorSchemeSeed: const Color(0xFF2563EB),
        useMaterial3: true,
      ),
      home: const SecurityDashboard(),
    );
  }
}

class SecurityDashboard extends StatefulWidget {
  const SecurityDashboard({super.key});

  @override
  State<SecurityDashboard> createState() => _SecurityDashboardState();
}

class _SecurityDashboardState extends State<SecurityDashboard>
    with WidgetsBindingObserver {
  final _pmss = PMSS.instance;

  String _status = 'Not initialized';
  RiskLevel _riskLevel = RiskLevel.untrusted;
  int _riskScore = 0;
  String? _appHash;
  String _deviceHash = '';
  final List<ThreatEvent> _threats = [];
  StreamSubscription<ThreatEvent>? _threatSub;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _initPMSS();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _threatSub?.cancel();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    switch (state) {
      case AppLifecycleState.resumed:
        _pmss.onResume();
      case AppLifecycleState.paused:
        _pmss.onPause();
      default:
        break;
    }
  }

  Future<void> _initPMSS() async {
    setState(() => _status = 'Initializing...');

    try {
      // Option 1: Initialize with activation token (recommended)
      // await _pmss.init(activationToken: 'YOUR_TOKEN_HERE');

      // Option 2: Initialize with manual config (for dev/testing)
      await _pmss.initWithConfig(
        appId: 'com.paymedia.pmss.example',
        apiKey: 'dev-api-key',
        modules: {
          PMSSModule.appShield,
          PMSSModule.deviceShield,
          PMSSModule.overlayShield,
          PMSSModule.ratShield,
        },
        environment: PMSSEnvironment.dev,
      );

      // Listen for threat events
      _threatSub = _pmss.onThreat.listen((event) {
        setState(() {
          _threats.insert(0, event);
          if (_threats.length > 50) _threats.removeLast();
        });
        _refreshStatus();
      });

      await _refreshStatus();
      setState(() => _status = 'Running');
    } catch (e) {
      setState(() => _status = 'Init failed: $e');
    }
  }

  Future<void> _refreshStatus() async {
    try {
      final level = await _pmss.getRiskLevel();
      final score = await _pmss.getRiskScore();
      final hash = await _pmss.getAppHash();
      final deviceHash = await _pmss.getDeviceHash();

      setState(() {
        _riskLevel = level;
        _riskScore = score;
        _appHash = hash;
        _deviceHash = deviceHash;
      });
    } catch (_) {}
  }

  Color _riskColor() {
    switch (_riskLevel) {
      case RiskLevel.trusted:
        return Colors.green;
      case RiskLevel.moderate:
        return Colors.orange;
      case RiskLevel.low:
        return Colors.deepOrange;
      case RiskLevel.untrusted:
        return Colors.red;
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('PMSS Security Dashboard'),
        backgroundColor: const Color(0xFF1E293B),
        foregroundColor: Colors.white,
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          // Status Card
          Card(
            child: ListTile(
              leading: Icon(
                _pmss.isInitialized ? Icons.shield : Icons.shield_outlined,
                color: _pmss.isInitialized ? Colors.green : Colors.grey,
              ),
              title: const Text('SDK Status'),
              subtitle: Text(_status),
            ),
          ),
          const SizedBox(height: 8),

          // Risk Assessment Card
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text('Risk Assessment',
                      style: TextStyle(fontWeight: FontWeight.bold, fontSize: 16)),
                  const SizedBox(height: 12),
                  Row(
                    children: [
                      Container(
                        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                        decoration: BoxDecoration(
                          color: _riskColor().withValues(alpha: 0.15),
                          borderRadius: BorderRadius.circular(20),
                        ),
                        child: Text(
                          _riskLevel.name.toUpperCase(),
                          style: TextStyle(
                            color: _riskColor(),
                            fontWeight: FontWeight.bold,
                          ),
                        ),
                      ),
                      const SizedBox(width: 12),
                      Text('Score: $_riskScore / 100',
                          style: const TextStyle(fontSize: 16)),
                    ],
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 8),

          // App Integrity Card
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text('App Integrity',
                      style: TextStyle(fontWeight: FontWeight.bold, fontSize: 16)),
                  const SizedBox(height: 12),
                  Text('App Hash: ${_appHash != null ? '${_appHash!.substring(0, 16)}...' : 'N/A'}',
                      style: const TextStyle(fontFamily: 'monospace', fontSize: 13)),
                  const SizedBox(height: 4),
                  Text('Device Hash: ${_deviceHash.isNotEmpty ? '${_deviceHash.substring(0, 16)}...' : 'N/A'}',
                      style: const TextStyle(fontFamily: 'monospace', fontSize: 13)),
                ],
              ),
            ),
          ),
          const SizedBox(height: 8),

          // Threat Events Card
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      const Text('Threat Events',
                          style: TextStyle(fontWeight: FontWeight.bold, fontSize: 16)),
                      Text('${_threats.length} events',
                          style: const TextStyle(color: Colors.grey)),
                    ],
                  ),
                  const SizedBox(height: 12),
                  if (_threats.isEmpty)
                    const Padding(
                      padding: EdgeInsets.symmetric(vertical: 24),
                      child: Center(
                        child: Text('No threats detected',
                            style: TextStyle(color: Colors.grey)),
                      ),
                    )
                  else
                    ..._threats.take(10).map((event) => Padding(
                          padding: const EdgeInsets.symmetric(vertical: 4),
                          child: Row(
                            children: [
                              Container(
                                width: 8,
                                height: 8,
                                decoration: BoxDecoration(
                                  shape: BoxShape.circle,
                                  color: event.severity == Severity.critical ||
                                          event.severity == Severity.high
                                      ? Colors.red
                                      : event.severity == Severity.medium
                                          ? Colors.orange
                                          : Colors.grey,
                                ),
                              ),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Text(
                                  '${event.threatClass.name} (${event.module.name})',
                                  style: const TextStyle(fontSize: 13),
                                ),
                              ),
                              Text(
                                event.actionTaken.name.toUpperCase(),
                                style: const TextStyle(
                                  fontSize: 11,
                                  fontWeight: FontWeight.bold,
                                  color: Colors.grey,
                                ),
                              ),
                            ],
                          ),
                        )),
                ],
              ),
            ),
          ),
        ],
      ),
      floatingActionButton: FloatingActionButton(
        onPressed: _refreshStatus,
        child: const Icon(Icons.refresh),
      ),
    );
  }
}
