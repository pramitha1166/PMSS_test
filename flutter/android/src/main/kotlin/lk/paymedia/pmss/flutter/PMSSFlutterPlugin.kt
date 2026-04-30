/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS Flutter Plugin - Android Platform Channel Handler
 *
 * Thin bridge between Flutter's MethodChannel and the native PMSS SDK.
 * All detection logic runs in the native Kotlin SDK.
 */

package lk.paymedia.pmss.flutter

import android.app.Activity
import android.content.Context
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.MethodChannel.MethodCallHandler
import io.flutter.plugin.common.MethodChannel.Result
import lk.paymedia.pmss.core.PMSS
import lk.paymedia.pmss.core.PMSSConfig
import lk.paymedia.pmss.core.PMSSModuleType
import lk.paymedia.pmss.core.models.ThreatEvent
import lk.paymedia.pmss.appshield.AppShieldModule
import lk.paymedia.pmss.deviceshield.DeviceShieldModule
import lk.paymedia.pmss.overlayshield.OverlayShieldModule
import lk.paymedia.pmss.ratshield.RATShieldModule

class PMSSFlutterPlugin : FlutterPlugin, MethodCallHandler, ActivityAware,
    EventChannel.StreamHandler {

    private lateinit var methodChannel: MethodChannel
    private lateinit var eventChannel: EventChannel
    private lateinit var context: Context
    private var activity: Activity? = null
    private var eventSink: EventChannel.EventSink? = null

    // ── FlutterPlugin ────────────────────────────────────────────

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        context = binding.applicationContext

        methodChannel = MethodChannel(binding.binaryMessenger, "lk.paymedia.pmss/methods")
        methodChannel.setMethodCallHandler(this)

        eventChannel = EventChannel(binding.binaryMessenger, "lk.paymedia.pmss/threat_events")
        eventChannel.setStreamHandler(this)
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        methodChannel.setMethodCallHandler(null)
        eventChannel.setStreamHandler(null)
    }

    // ── ActivityAware ────────────────────────────────────────────

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        activity = binding.activity
    }

    override fun onDetachedFromActivityForConfigChanges() {
        activity = null
    }

    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) {
        activity = binding.activity
    }

    override fun onDetachedFromActivity() {
        activity = null
    }

    // ── EventChannel.StreamHandler ───────────────────────────────

    override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
        eventSink = events
    }

    override fun onCancel(arguments: Any?) {
        eventSink = null
    }

    // ── MethodCallHandler ────────────────────────────────────────

    override fun onMethodCall(call: MethodCall, result: Result) {
        when (call.method) {
            "pmss_init" -> handleInit(call, result)
            "pmss_initWithConfig" -> handleInitWithConfig(call, result)
            "pmss_getRiskLevel" -> handleGetRiskLevel(result)
            "pmss_getRiskScore" -> handleGetRiskScore(result)
            "pmss_getAppHash" -> handleGetAppHash(result)
            "pmss_getDeviceHash" -> handleGetDeviceHash(result)
            "pmss_onResume" -> handleOnResume(result)
            "pmss_onPause" -> handleOnPause(result)
            "pmss_shutdown" -> handleShutdown(result)
            else -> result.notImplemented()
        }
    }

    // ── Method Handlers ──────────────────────────────────────────

    private fun handleInit(call: MethodCall, result: Result) {
        val token = call.argument<String>("activation_token")
        if (token == null) {
            result.error("INVALID_ARGUMENT", "activation_token is required", null)
            return
        }

        try {
            PMSS.init(context) {
                activationToken = token
                onThreat = { event -> forwardThreatToFlutter(event) }
            }
            registerModules()
            result.success(null)
        } catch (e: Exception) {
            result.error("INIT_FAILED", e.message, null)
        }
    }

    private fun handleInitWithConfig(call: MethodCall, result: Result) {
        val appId = call.argument<String>("app_id") ?: ""
        val apiKey = call.argument<String>("api_key") ?: ""
        val configUrl = call.argument<String>("config_url")
        val moduleNames = call.argument<List<String>>("modules") ?: emptyList()
        val envName = call.argument<String>("environment") ?: "production"

        try {
            PMSS.init(context) {
                this.appId = appId
                this.apiKey = apiKey
                if (configUrl != null) this.configUrl = configUrl
                this.modules = moduleNames.mapNotNull { name ->
                    try { PMSSModuleType.valueOf(name) } catch (_: Exception) { null }
                }.toSet()
                this.environment = when (envName.lowercase()) {
                    "dev" -> PMSSConfig.Environment.DEV
                    "staging" -> PMSSConfig.Environment.STAGING
                    else -> PMSSConfig.Environment.PRODUCTION
                }
                onThreat = { event -> forwardThreatToFlutter(event) }
            }
            registerModules()
            result.success(null)
        } catch (e: Exception) {
            result.error("INIT_FAILED", e.message, null)
        }
    }

    private fun handleGetRiskLevel(result: Result) {
        try {
            val level = PMSS.getSessionRiskLevel()
            result.success(level.name.lowercase())
        } catch (e: Exception) {
            result.error("NOT_INITIALIZED", e.message, null)
        }
    }

    private fun handleGetRiskScore(result: Result) {
        try {
            val score = PMSS.getSessionRiskScore()
            result.success(score)
        } catch (e: Exception) {
            result.error("NOT_INITIALIZED", e.message, null)
        }
    }

    private fun handleGetAppHash(result: Result) {
        try {
            val hash = PMSS.getAppHash()
            result.success(hash)
        } catch (e: Exception) {
            result.error("NOT_INITIALIZED", e.message, null)
        }
    }

    private fun handleGetDeviceHash(result: Result) {
        try {
            val hash = PMSS.getDeviceHash()
            result.success(hash)
        } catch (e: Exception) {
            result.error("NOT_INITIALIZED", e.message, null)
        }
    }

    private fun handleOnResume(result: Result) {
        activity?.let { PMSS.onResume(it) }
        result.success(null)
    }

    private fun handleOnPause(result: Result) {
        activity?.let { PMSS.onPause(it) }
        result.success(null)
    }

    private fun handleShutdown(result: Result) {
        try {
            PMSS.shutdown()
            result.success(null)
        } catch (e: Exception) {
            result.error("SHUTDOWN_FAILED", e.message, null)
        }
    }

    // ── Helpers ──────────────────────────────────────────────────

    private fun registerModules() {
        val pmss = PMSS
        val config = pmss.getConfig()

        if (config.modules.contains(PMSSModuleType.APPSHIELD)) {
            pmss.registerModule(AppShieldModule())
        }
        if (config.modules.contains(PMSSModuleType.DEVICESHIELD)) {
            pmss.registerModule(DeviceShieldModule())
        }
        if (config.modules.contains(PMSSModuleType.OVERLAYSHIELD)) {
            pmss.registerModule(OverlayShieldModule())
        }
        if (config.modules.contains(PMSSModuleType.RATSHIELD)) {
            pmss.registerModule(RATShieldModule())
        }
    }

    private fun forwardThreatToFlutter(event: ThreatEvent) {
        val sink = eventSink ?: return
        val map = HashMap<String, Any?>()
        map["event_id"] = event.eventId
        map["timestamp"] = event.timestamp
        map["module"] = event.module.name.lowercase()
        map["threat_class"] = event.threatClass.name.lowercase()
        map["severity"] = event.severity.name.lowercase()
        map["action_taken"] = event.actionTaken.name.lowercase()
        map["os_platform"] = event.osPlatform
        map["os_version"] = event.osVersion
        map["sdk_version"] = event.sdkVersion
        map["offender_pkg"] = event.offenderPkg
        map["risk_score"] = event.riskScore

        // Must dispatch to main thread for Flutter
        activity?.runOnUiThread { sink.success(map) }
            ?: sink.success(map)
    }
}
