// Copyright (c) 2025 PayMedia (Pvt) Ltd. All rights reserved.
// PMSS Flutter Plugin - iOS Platform Channel Handler
//
// Thin bridge between Flutter's MethodChannel and the native PMSS Swift SDK.
// All detection logic runs in the native Swift SDK.

import Flutter
import UIKit
import Core
import AppShield
import DeviceShield
import OverlayShield
import RATShield

public class PMSSFlutterPlugin: NSObject, FlutterPlugin, FlutterStreamHandler {

    private var eventSink: FlutterEventSink?

    // ── FlutterPlugin Registration ───────────────────────────────

    public static func register(with registrar: FlutterPluginRegistrar) {
        let methodChannel = FlutterMethodChannel(
            name: "lk.paymedia.pmss/methods",
            binaryMessenger: registrar.messenger()
        )
        let eventChannel = FlutterEventChannel(
            name: "lk.paymedia.pmss/threat_events",
            binaryMessenger: registrar.messenger()
        )

        let instance = PMSSFlutterPlugin()
        registrar.addMethodCallDelegate(instance, channel: methodChannel)
        eventChannel.setStreamHandler(instance)
    }

    // ── FlutterStreamHandler ─────────────────────────────────────

    public func onListen(withArguments arguments: Any?,
                         eventSink events: @escaping FlutterEventSink) -> FlutterError? {
        self.eventSink = events
        return nil
    }

    public func onCancel(withArguments arguments: Any?) -> FlutterError? {
        self.eventSink = nil
        return nil
    }

    // ── MethodCallHandler ────────────────────────────────────────

    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        switch call.method {
        case "pmss_init":
            handleInit(call: call, result: result)
        case "pmss_initWithConfig":
            handleInitWithConfig(call: call, result: result)
        case "pmss_getRiskLevel":
            handleGetRiskLevel(result: result)
        case "pmss_getRiskScore":
            handleGetRiskScore(result: result)
        case "pmss_getAppHash":
            handleGetAppHash(result: result)
        case "pmss_getDeviceHash":
            handleGetDeviceHash(result: result)
        case "pmss_onResume":
            // iOS handles lifecycle automatically via NotificationCenter
            result(nil)
        case "pmss_onPause":
            result(nil)
        case "pmss_shutdown":
            handleShutdown(result: result)
        default:
            result(FlutterMethodNotImplemented)
        }
    }

    // ── Method Implementations ───────────────────────────────────

    private func handleInit(call: FlutterMethodCall, result: @escaping FlutterResult) {
        guard let args = call.arguments as? [String: Any],
              let token = args["activation_token"] as? String else {
            result(FlutterError(code: "INVALID_ARGUMENT",
                                message: "activation_token is required", details: nil))
            return
        }

        Task {
            do {
                // Set delegate for threat event forwarding
                PMSS.shared.delegate = ThreatForwarder(sink: { [weak self] map in
                    DispatchQueue.main.async { self?.eventSink?(map) }
                })

                try await PMSS.shared.initialize(activationToken: token)
                registerModules()

                DispatchQueue.main.async { result(nil) }
            } catch {
                DispatchQueue.main.async {
                    result(FlutterError(code: "INIT_FAILED",
                                        message: error.localizedDescription, details: nil))
                }
            }
        }
    }

    private func handleInitWithConfig(call: FlutterMethodCall, result: @escaping FlutterResult) {
        guard let args = call.arguments as? [String: Any],
              let appId = args["app_id"] as? String,
              let apiKey = args["api_key"] as? String else {
            result(FlutterError(code: "INVALID_ARGUMENT",
                                message: "app_id and api_key are required", details: nil))
            return
        }

        let configUrl = (args["config_url"] as? String).flatMap { URL(string: $0) }
        let moduleNames = args["modules"] as? [String] ?? []
        let envName = args["environment"] as? String ?? "production"

        let modules: Set<PMSSModuleType> = Set(moduleNames.compactMap { name in
            PMSSModuleType(rawValue: name.lowercased())
        })

        let environment: PMSSEnvironment
        switch envName.lowercased() {
        case "dev": environment = .dev
        case "staging": environment = .staging
        default: environment = .production
        }

        Task {
            PMSS.shared.delegate = ThreatForwarder(sink: { [weak self] map in
                DispatchQueue.main.async { self?.eventSink?(map) }
            })

            await PMSS.shared.initialize(
                appId: appId,
                apiKey: apiKey,
                configURL: configUrl,
                modules: modules
            )
            registerModules()

            DispatchQueue.main.async { result(nil) }
        }
    }

    private func handleGetRiskLevel(result: @escaping FlutterResult) {
        let level = PMSS.shared.sessionRiskLevel
        result(level.rawValue)
    }

    private func handleGetRiskScore(result: @escaping FlutterResult) {
        Task {
            let score = await PolicyEngine.shared.sessionRiskScore
            DispatchQueue.main.async { result(score) }
        }
    }

    private func handleGetAppHash(result: @escaping FlutterResult) {
        Task {
            let hash = await PMSS.shared.getAppHash()
            DispatchQueue.main.async { result(hash) }
        }
    }

    private func handleGetDeviceHash(result: @escaping FlutterResult) {
        let hash = DeviceFingerprint.generate()
        result(hash)
    }

    private func handleShutdown(result: @escaping FlutterResult) {
        PMSS.shared.shutdown()
        result(nil)
    }

    // ── Module Registration ──────────────────────────────────────

    private func registerModules() {
        guard let config = PMSS.shared.config else { return }

        if config.modules.contains(.appShield) {
            PMSS.shared.registerModule(AppShieldModule())
        }
        if config.modules.contains(.deviceShield) {
            PMSS.shared.registerModule(DeviceShieldModule())
        }
        if config.modules.contains(.overlayShield) {
            PMSS.shared.registerModule(OverlayShieldModule())
        }
        if config.modules.contains(.ratShield) {
            PMSS.shared.registerModule(RATShieldModule())
        }
    }
}

// ── Threat Event Forwarder ───────────────────────────────────

/// Implements PMSSDelegate to forward threat events to Flutter's EventChannel.
private class ThreatForwarder: PMSSDelegate {
    let sink: ([String: Any?]) -> Void

    init(sink: @escaping ([String: Any?]) -> Void) {
        self.sink = sink
    }

    func pmss(_ suite: PMSS, didDetect event: ThreatEvent) {
        let map: [String: Any?] = [
            "event_id": event.id.uuidString,
            "timestamp": event.timestamp.description,
            "module": event.module.rawValue,
            "threat_class": event.threatClass.rawValue,
            "severity": event.severity.rawValue,
            "action_taken": event.actionTaken.rawValue,
            "os_platform": event.osPlatform,
            "os_version": event.osVersion,
            "sdk_version": event.sdkVersion,
            "offender_pkg": event.offenderPkg,
            "risk_score": event.riskScore,
        ]
        sink(map)
    }

    func pmss(_ suite: PMSS, didUpdateRiskLevel level: RiskLevel) {
        // Could be forwarded via a separate event channel if needed
    }
}
