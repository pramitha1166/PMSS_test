/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core

import android.app.Activity
import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.launch
import lk.paymedia.pmss.core.config.ConfigManager
import lk.paymedia.pmss.core.enforcement.ActionEnforcer
import lk.paymedia.pmss.core.enforcement.EnforcementState
import lk.paymedia.pmss.core.enforcement.PMSSBlockedActivity
import lk.paymedia.pmss.core.event.EventQueue
import lk.paymedia.pmss.core.event.EventReporter
import lk.paymedia.pmss.core.models.PMSSAction
import lk.paymedia.pmss.core.models.RiskLevel
import lk.paymedia.pmss.core.models.Severity
import lk.paymedia.pmss.core.models.ThreatClass
import lk.paymedia.pmss.core.models.ThreatEvent
import lk.paymedia.pmss.core.`native`.PMSSNative
import lk.paymedia.pmss.core.policy.PolicyEngine
import lk.paymedia.pmss.core.security.DeviceFingerprint
import lk.paymedia.pmss.core.security.IntegrityChecker
import lk.paymedia.pmss.core.security.SecureKeyStore
import lk.paymedia.pmss.core.util.PMSSLogger
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Singleton entry point for the PayMedia Mobile Security Suite (PMSS) SDK.
 *
 * ## Initialization
 *
 * The SDK must be initialized once, typically in `Application.onCreate()`:
 *
 * ```kotlin
 * class MyApplication : Application() {
 *     override fun onCreate() {
 *         super.onCreate()
 *
 *         PMSS.init(this) {
 *             appId = "com.example.mybank"
 *             apiKey = "pmss_live_abc123..."
 *             environment = PMSSConfig.Environment.PRODUCTION
 *             modules = setOf(
 *                 PMSSModuleType.APPSHIELD,
 *                 PMSSModuleType.OVERLAYSHIELD,
 *                 PMSSModuleType.DEVICESHIELD
 *             )
 *             onThreat = { event ->
 *                 Log.w("PMSS", "Threat detected: ${event.threatClass}")
 *             }
 *         }
 *     }
 * }
 * ```
 *
 * ## Activity Lifecycle
 *
 * Forward activity lifecycle events for activity-aware modules:
 *
 * ```kotlin
 * class SecureActivity : AppCompatActivity() {
 *     override fun onResume() {
 *         super.onResume()
 *         PMSS.onResume(this)
 *     }
 *
 *     override fun onPause() {
 *         super.onPause()
 *         PMSS.onPause(this)
 *     }
 *
 *     override fun onDestroy() {
 *         super.onDestroy()
 *         PMSS.onDestroy(this)
 *     }
 * }
 * ```
 *
 * @see PMSSConfig for configuration options.
 * @see PMSSModule for module implementation contract.
 */
object PMSS {

    private const val TAG = "PMSS"

    /**
     * F8 — delay between showing the cold-start BLOCK UI and re-issuing
     * `nativeKill`. Long enough for the activity to render on mid-range
     * devices; short enough that the attacker cannot meaningfully
     * interact with the host app.
     */
    private const val COLD_START_KILL_DELAY_MS = 2000L

    private val initialized = AtomicBoolean(false)
    private val modules = ConcurrentHashMap<PMSSModuleType, PMSSModule>()

    private lateinit var appContext: Context
    private lateinit var config: PMSSConfig
    private lateinit var secureKeyStore: SecureKeyStore
    private lateinit var integrityChecker: IntegrityChecker
    private lateinit var policyEngine: PolicyEngine
    private lateinit var eventQueue: EventQueue
    private lateinit var eventReporter: EventReporter
    private lateinit var configManager: ConfigManager

    /**
     * Optional provider for a certificate-pinned OkHttpClient.
     * Set by CryptoShield module when registered. Propagates to
     * ConfigManager and EventReporter.
     */
    var secureHttpClientProvider: lk.paymedia.pmss.core.network.SecureHttpClientProvider? = null
        set(value) {
            field = value
            if (initialized.get()) {
                configManager.secureHttpClientProvider = value
                eventReporter.secureHttpClientProvider = value
            }
        }

    private val sdkScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    @Volatile
    private var sessionHash: String = ""

    /**
     * Initializes the PMSS SDK with the given configuration.
     *
     * This method must be called exactly once, typically in
     * `Application.onCreate()`. Subsequent calls will log a warning
     * and return without re-initializing.
     *
     * ## Initialization Sequence
     *
     * 1. If `activationToken` is set, decodes it to populate `appId`, `configUrl`, etc.
     * 2. Validates configuration.
     * 3. Initializes security primitives (Keystore, device fingerprint).
     * 4. Performs integrity checks (signature, hooking framework detection).
     * 5. Initializes the policy engine and config manager.
     * 6. Starts the event reporter.
     * 7. Initializes and starts all registered modules.
     *
     * @param context The application [Context]. Must be the Application context.
     * @param block DSL-style configuration builder.
     * @throws IllegalStateException if configuration is invalid.
     */
    fun init(context: Context, block: PMSSConfig.() -> Unit) {
        if (!initialized.compareAndSet(false, true)) {
            PMSSLogger.w(TAG, "PMSS.init() called more than once, ignoring")
            return
        }

        appContext = context.applicationContext
        config = PMSSConfig().apply(block)

        // F8 — cold-start enforcement check.
        //
        // If a previous session called `nativeKill` (or launched BLOCK)
        // and then the process restarted — whether because the attacker
        // `adb am force-stop`ped and re-launched, or because `exit_group`
        // was intercepted and the SDK ultimately survived — we must
        // re-enforce before any detectors run, any networking happens,
        // or any Activity of the host app takes control.
        //
        // This is the very first thing after config parsing so nothing
        // the attacker might hook at a later init step can prevent it.
        try {
            EnforcementState.initialize(appContext)
            ActionEnforcer.attachContext(appContext)
            val snap = EnforcementState.read()
            if (snap.requested) {
                PMSSLogger.e(
                    TAG,
                    "SDK cold-start after previous KILL enforcement — app blocked " +
                        "(reason=${snap.reason}, ts=${snap.timestampMs})"
                )

                // Launch BLOCK UI using the cached threat class. The UI
                // gives the user ~2s to read the message before the
                // process is terminated again.
                try {
                    val intent = android.content.Intent(appContext, PMSSBlockedActivity::class.java).apply {
                        putExtra(PMSSBlockedActivity.EXTRA_THREAT_CLASS, snap.reason ?: "UNKNOWN")
                        putExtra(PMSSBlockedActivity.EXTRA_SEVERITY, Severity.CRITICAL.name)
                        flags = android.content.Intent.FLAG_ACTIVITY_NEW_TASK or
                            android.content.Intent.FLAG_ACTIVITY_CLEAR_TOP
                    }
                    appContext.startActivity(intent)
                } catch (t: Throwable) {
                    PMSSLogger.e(TAG, "Cold-start BLOCK UI launch failed", t)
                }

                // Schedule a second nativeKill shortly after so the BLOCK
                // UI has a chance to render but the host app's main
                // components never initialise.
                android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({
                    try {
                        PMSSNative.nativeKill(1)
                    } catch (t: Throwable) {
                        // If native kill is unreachable, fall back to
                        // Process.killProcess. Still better than letting
                        // the host app proceed.
                        android.os.Process.killProcess(android.os.Process.myPid())
                    }
                }, COLD_START_KILL_DELAY_MS)

                // Do NOT proceed with the normal init sequence.
                return
            }
        } catch (t: Throwable) {
            // EnforcementState hard failures shouldn't brick the SDK on
            // first launch. Log and continue with normal init.
            PMSSLogger.w(TAG, "Cold-start enforcement check failed; continuing", t)
        }

        // Configure logging based on environment
        when (config.environment) {
            PMSSConfig.Environment.DEV -> PMSSLogger.setDebugMode(true)
            PMSSConfig.Environment.STAGING -> {
                PMSSLogger.setLogLevel(PMSSLogger.LogLevel.DEBUG)
            }
            PMSSConfig.Environment.PRODUCTION -> {
                PMSSLogger.setLogLevel(PMSSLogger.LogLevel.WARN)
            }
        }

        PMSSLogger.i(TAG, "Initializing PMSS SDK v${BuildConfig.PMSS_SDK_VERSION}")

        // Native toolchain smoke test. If libpmss_core.so is stripped or
        // its JNI method table was tampered with, this blows up SDK init
        // before any security-critical code runs. Placeholder until F1/F7/F8
        // wire real native logic into the bridge.
        require(PMSSNative.ping() == 42) { "PMSS native library ping failed" }

        // Native .so is loaded and JNI bridge is healthy — unlock the
        // F8 native kill path inside ActionEnforcer.
        ActionEnforcer.markNativeAvailable(true)

        // If an activation token is provided, decode it to populate config fields.
        // Parsing failures must NOT crash the host app — fall back to manual config.
        if (config.activationToken != null) {
            try {
                config.parseActivationToken()
                PMSSLogger.i(
                    TAG,
                    "PMSS initialized with activation token for org: ${config.orgSlug}, " +
                        "app: ${config.appId}, env: ${config.environment}"
                )
            } catch (e: Exception) {
                PMSSLogger.e(
                    TAG,
                    "Failed to parse activation token, continuing with manual config fields",
                    e
                )
            }
        }

        // Validate configuration
        config.validate()

        // Initialize security primitives
        secureKeyStore = SecureKeyStore()
        integrityChecker = IntegrityChecker()

        // Enforce hardware-backed HMAC keys (F11). Eagerly create the two
        // SDK-owned HMAC keys and verify they reside in StrongBox / TEE.
        // On emulators, Keystore commonly returns software-backed keys —
        // relax the check to a warning so developer builds still run.
        verifyHmacKeysHardwareBacked()

        // Generate device and session identifiers
        val deviceHash = DeviceFingerprint.generate(appContext)
        sessionHash = DeviceFingerprint.generateSessionHash(
            appContext,
            System.currentTimeMillis().toString()
        )
        PMSSLogger.d(TAG, "Device hash generated, session initialized")

        // Perform integrity checks
        sdkScope.launch {
            val integrityResult = integrityChecker.performFullCheck(appContext)
            if (integrityResult.status == IntegrityChecker.IntegrityStatus.FAILED) {
                PMSSLogger.e(TAG, "Integrity check failed: ${integrityResult.reason}")
                // In production, critical integrity failures may warrant shutting down
                if (config.environment == PMSSConfig.Environment.PRODUCTION) {
                    PMSSLogger.e(TAG, "SDK operating in degraded mode due to integrity failure")
                }
            } else {
                PMSSLogger.i(TAG, "Integrity checks passed")
            }
        }

        // Initialize policy engine
        policyEngine = PolicyEngine()

        // Bootstrap kill-switch replay protection (F6). Loads the persisted
        // nonce cache + monotonic issuedAt watermark so a captured legitimate
        // payload cannot be replayed after a process restart.
        lk.paymedia.pmss.core.killswitch.KillSwitchVerifier.getInstance()
        lk.paymedia.pmss.core.killswitch.KillSwitchVerifier.getInstance().initialize(appContext)

        // Initialize event system
        eventQueue = EventQueue(appContext, secureKeyStore)
        eventReporter = EventReporter(appContext, config, secureKeyStore, eventQueue)
        eventReporter.start()

        // Initialize config manager and observe changes
        configManager = ConfigManager(appContext, config, secureKeyStore)

        // Wire the event reporter and identity fields into the config manager
        // so that malformed / signature-invalid kill-switch payloads (F14)
        // surface as ThreatEvents through the normal signing pipeline.
        configManager.eventReporter = eventReporter
        configManager.deviceHash = deviceHash
        configManager.sessionHash = sessionHash
        configManager.sdkVersion = BuildConfig.PMSS_SDK_VERSION

        configManager.configState
            .onEach { newConfig ->
                policyEngine.updatePolicy(newConfig)
                PMSSLogger.d(TAG, "Policy engine updated with config version ${newConfig.version}")
            }
            .launchIn(sdkScope)
        configManager.start()

        // Install the tampering reporter BEFORE freezing so any post-init
        // mutation attempt can be surfaced as a ThreatEvent. Then freeze
        // the config so the DSL-mutable runtime fields become immutable.
        config.tamperingReporter = { fieldName ->
            try {
                val event = ThreatEvent(
                    timestamp = java.time.Instant.now().toString(),
                    appId = config.appId,
                    deviceHash = deviceHash,
                    sessionHash = sessionHash,
                    module = PMSSModuleType.ORCHESTRATION,
                    threatClass = ThreatClass.CONFIG_TAMPERING,
                    severity = Severity.HIGH,
                    actionTaken = PMSSAction.REPORT,
                    osVersion = android.os.Build.VERSION.RELEASE ?: "unknown",
                    sdkVersion = BuildConfig.PMSS_SDK_VERSION,
                    offenderPkg = fieldName,
                    riskScore = policyEngine.sessionRiskScore
                )
                eventReporter.report(event)
            } catch (e: Exception) {
                PMSSLogger.e(TAG, "Failed to report CONFIG_TAMPERING event for $fieldName", e)
            }
        }
        config.frozen = true

        PMSSLogger.i(TAG, "PMSS SDK initialized successfully")
    }

    /**
     * Registers a security module with the SDK.
     *
     * Modules must implement [PMSSModule] and declare a unique
     * [PMSSModuleType]. Duplicate module types are rejected.
     *
     * The module is initialized and started if it is included in
     * the SDK configuration's module set.
     *
     * @param module The module implementation to register.
     * @throws IllegalStateException if the SDK has not been initialized.
     */
    fun registerModule(module: PMSSModule) {
        checkInitialized()

        val type = module.moduleType

        if (modules.containsKey(type)) {
            PMSSLogger.w(TAG, "Module already registered: ${type.displayName}, ignoring")
            return
        }

        modules[type] = module

        // Initialize and start if configured
        if (config.modules.contains(type)) {
            try {
                module.initialize(appContext, config)
                module.start()
                PMSSLogger.i(TAG, "Module started: ${type.displayName}")
            } catch (e: Exception) {
                PMSSLogger.e(TAG, "Failed to start module: ${type.displayName}", e)
            }
        } else {
            PMSSLogger.d(TAG, "Module registered but not in active config: ${type.displayName}")
        }
    }

    /**
     * Forwards the `onResume` lifecycle event to all registered modules.
     *
     * @param activity The resumed [Activity].
     */
    fun onResume(activity: Activity) {
        checkInitialized()

        // Track the current foreground Activity for action enforcement
        ActionEnforcer.setCurrentActivity(activity)

        modules.values.forEach { module ->
            try {
                if (module.isRunning()) {
                    module.onResume(activity)
                }
            } catch (e: Exception) {
                PMSSLogger.e(TAG, "Error in ${module.moduleType.displayName}.onResume", e)
            }
        }
    }

    /**
     * Forwards the `onPause` lifecycle event to all registered modules.
     *
     * @param activity The paused [Activity].
     */
    fun onPause(activity: Activity) {
        checkInitialized()

        // Clear the Activity reference to avoid holding stale references
        ActionEnforcer.clearCurrentActivity()

        modules.values.forEach { module ->
            try {
                if (module.isRunning()) {
                    module.onPause(activity)
                }
            } catch (e: Exception) {
                PMSSLogger.e(TAG, "Error in ${module.moduleType.displayName}.onPause", e)
            }
        }
    }

    /**
     * Forwards the `onDestroy` lifecycle event to all registered modules.
     *
     * @param activity The destroyed [Activity].
     */
    fun onDestroy(activity: Activity) {
        checkInitialized()
        modules.values.forEach { module ->
            try {
                if (module.isRunning()) {
                    module.onDestroy(activity)
                }
            } catch (e: Exception) {
                PMSSLogger.e(TAG, "Error in ${module.moduleType.displayName}.onDestroy", e)
            }
        }
    }

    /**
     * Returns the current session risk level based on the aggregated
     * risk score from the policy engine.
     *
     * @return The current [RiskLevel].
     * @throws IllegalStateException if the SDK has not been initialized.
     */
    fun getSessionRiskLevel(): RiskLevel {
        checkInitialized()
        return RiskLevel.fromScore(policyEngine.sessionRiskScore)
    }

    /**
     * Returns the current session risk score (0-100).
     *
     * @return The numeric risk score.
     */
    fun getSessionRiskScore(): Int {
        checkInitialized()
        return policyEngine.sessionRiskScore
    }

    /**
     * Returns the device fingerprint hash.
     *
     * @return The SHA-256 device fingerprint hex string.
     */
    fun getDeviceHash(): String {
        checkInitialized()
        return DeviceFingerprint.generate(appContext)
    }

    /**
     * Returns a composite SHA-256 hash uniquely identifying this APK release.
     *
     * Deterministic: same APK on any device = same hash. Different version or
     * repackaged APK = different hash. Send with API requests for server-side
     * tamper detection.
     *
     * @return A 64-character lowercase hex SHA-256 string, or `null` if a
     *         critical component could not be read (indicates tampering).
     */
    fun getAppHash(): String? {
        checkInitialized()
        return integrityChecker.getAppHash(appContext)
    }

    /**
     * Returns the current session hash.
     *
     * @return The session hash hex string.
     */
    fun getSessionHash(): String {
        checkInitialized()
        return sessionHash
    }

    /**
     * Returns the policy engine instance for direct module access.
     *
     * @return The [PolicyEngine] instance.
     */
    fun getPolicyEngine(): PolicyEngine {
        checkInitialized()
        return policyEngine
    }

    /**
     * Returns the event reporter for modules to report threats.
     *
     * @return The [EventReporter] instance.
     */
    fun getEventReporter(): EventReporter {
        checkInitialized()
        return eventReporter
    }

    /**
     * Returns the secure key store for modules requiring crypto operations.
     *
     * @return The [SecureKeyStore] instance.
     */
    fun getSecureKeyStore(): SecureKeyStore {
        checkInitialized()
        return secureKeyStore
    }

    /**
     * Returns the config manager for modules needing policy access.
     *
     * @return The [ConfigManager] instance.
     */
    fun getConfigManager(): ConfigManager {
        checkInitialized()
        return configManager
    }

    /**
     * Returns the SDK configuration.
     *
     * @return The [PMSSConfig] instance.
     */
    fun getConfig(): PMSSConfig {
        checkInitialized()
        return config
    }

    /**
     * Checks whether the SDK has been initialized.
     *
     * @return `true` if [init] has been called successfully.
     */
    fun isInitialized(): Boolean = initialized.get()

    /**
     * Shuts down the PMSS SDK and releases all resources.
     *
     * Stops all modules, cancels background jobs, and clears
     * internal state. After calling this method, [init] must be
     * called again before using the SDK.
     */
    fun shutdown() {
        if (!initialized.get()) return

        PMSSLogger.i(TAG, "Shutting down PMSS SDK")

        // Stop all modules
        modules.values.forEach { module ->
            try {
                module.stop()
                PMSSLogger.d(TAG, "Module stopped: ${module.moduleType.displayName}")
            } catch (e: Exception) {
                PMSSLogger.e(TAG, "Error stopping ${module.moduleType.displayName}", e)
            }
        }
        modules.clear()

        // Stop subsystems. Detach the event reporter wired into the config
        // manager so a dangling reference is not held after shutdown.
        configManager.eventReporter = null
        configManager.stop()
        eventReporter.shutdown()

        // Detach the tampering reporter; the config object may still be
        // held by integrator code after shutdown. Keep `frozen = true`
        // so a dangling reference remains immutable until re-init
        // constructs a new PMSSConfig.
        config.tamperingReporter = null

        // Reset state
        ActionEnforcer.reset()
        policyEngine.resetRiskScore()
        initialized.set(false)

        PMSSLogger.i(TAG, "PMSS SDK shut down")
    }

    /**
     * Eagerly generates the SDK's HMAC keys and verifies they live in
     * hardware (StrongBox or TEE). A software-backed key means `.encoded`
     * would return real bytes and a rooted attacker could lift the secret —
     * exactly the F11 vulnerability we're closing.
     *
     * Behaviour:
     * - Production + hardware-backed missing  -> throw [IllegalStateException]
     * - Non-production OR running on emulator -> log WARN and continue
     */
    private fun verifyHmacKeysHardwareBacked() {
        // F3: the former config-HMAC alias was removed — config signatures
        // are now ECDSA-verified against an embedded public key and require
        // no device-held secret. Only the event-signing HMAC key remains.
        val aliases = listOf(
            SecureKeyStore.KEY_ALIAS_EVENT_HMAC
        )

        val emulator = isLikelyEmulator()
        val production = config.environment == PMSSConfig.Environment.PRODUCTION

        aliases.forEach { alias ->
            val key = secureKeyStore.getOrCreateHmacKey(alias)
            val hwBacked = secureKeyStore.isKeyHardwareBacked(key)
            if (hwBacked) {
                PMSSLogger.d(TAG, "HMAC key '$alias' is hardware-backed")
            } else if (emulator || !production) {
                PMSSLogger.w(
                    TAG,
                    "HMAC key '$alias' is NOT hardware-backed " +
                        "(emulator=$emulator, env=${config.environment}); " +
                        "continuing in degraded mode."
                )
            } else {
                throw IllegalStateException(
                    "PMSS init aborted: HMAC key '$alias' is not hardware-backed. " +
                        "Device does not provide StrongBox or TEE. Refusing to run in " +
                        "production with software-only keys."
                )
            }
        }
    }

    /**
     * Lightweight emulator heuristic used only to relax the hardware-backed
     * key check during development. Not a security signal — full emulator
     * detection lives in AppShield.
     */
    private fun isLikelyEmulator(): Boolean {
        val fp = android.os.Build.FINGERPRINT?.lowercase().orEmpty()
        val model = android.os.Build.MODEL?.lowercase().orEmpty()
        val manufacturer = android.os.Build.MANUFACTURER?.lowercase().orEmpty()
        val brand = android.os.Build.BRAND?.lowercase().orEmpty()
        val device = android.os.Build.DEVICE?.lowercase().orEmpty()
        val product = android.os.Build.PRODUCT?.lowercase().orEmpty()
        val hardware = android.os.Build.HARDWARE?.lowercase().orEmpty()
        return fp.startsWith("generic") ||
            fp.startsWith("unknown") ||
            fp.contains("emulator") ||
            model.contains("emulator") ||
            model.contains("android sdk") ||
            manufacturer.contains("genymotion") ||
            (brand.startsWith("generic") && device.startsWith("generic")) ||
            product.contains("sdk") ||
            hardware.contains("goldfish") ||
            hardware.contains("ranchu")
    }

    /**
     * Throws if the SDK has not been initialized.
     */
    private fun checkInitialized() {
        check(initialized.get()) {
            "PMSS SDK not initialized. Call PMSS.init(context) { ... } first."
        }
    }
}
