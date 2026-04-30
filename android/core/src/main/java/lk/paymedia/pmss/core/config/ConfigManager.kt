/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

/*
 * OFFLINE RESILIENCE STRATEGY:
 * - All detection runs locally, zero network dependency
 * - Config and signatures cached in encrypted SharedPreferences
 * - Network failures never crash the host app
 * - Exponential backoff with jitter on repeated failures
 * - Circuit breaker opens after 3 consecutive failures (15min cooldown)
 * - Events queue locally (max 1000, max 24h age) and flush when backend available
 */

package lk.paymedia.pmss.core.config

import android.content.Context
import android.content.SharedPreferences
import com.squareup.moshi.Moshi
import com.squareup.moshi.kotlin.reflect.KotlinJsonAdapterFactory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import lk.paymedia.pmss.core.PMSSConfig
import lk.paymedia.pmss.core.PMSSModuleType
import lk.paymedia.pmss.core.event.EventReporter
import lk.paymedia.pmss.core.models.PMSSAction
import lk.paymedia.pmss.core.models.Severity
import lk.paymedia.pmss.core.models.ThreatClass
import lk.paymedia.pmss.core.models.ThreatEvent
import lk.paymedia.pmss.core.policy.PolicyConfig
import lk.paymedia.pmss.core.security.ConfigSignatureVerifier
import lk.paymedia.pmss.core.security.SecureKeyStore
import lk.paymedia.pmss.core.util.PMSSLogger
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.IOException
import java.util.concurrent.TimeUnit

/**
 * Manages the dynamic policy configuration for the PMSS SDK.
 *
 * ## Responsibilities
 *
 * - Loads policy configuration from the PayMedia Config Service.
 * - Validates payload signatures (HMAC) before applying configuration.
 * - Supports live-update via periodic polling and force-refresh.
 * - Caches configuration locally with encryption.
 * - Exposes an observable [StateFlow] of the current [PolicyConfig].
 *
 * ## Security
 *
 * All configuration payloads received from the network are verified
 * using HMAC-SHA256 before being applied. This prevents an attacker
 * from injecting malicious policy configurations via MITM attacks.
 *
 * ## Caching
 *
 * The last valid configuration is cached locally using encrypted
 * [SharedPreferences] (via Android Keystore). On startup, the cached
 * configuration is loaded first, then a network refresh is attempted.
 *
 * @param context The application [Context].
 * @param sdkConfig The SDK configuration.
 * @param secureKeyStore The secure key store for HMAC verification and encryption.
 */
class ConfigManager(
    private val context: Context,
    private val sdkConfig: PMSSConfig,
    private val secureKeyStore: SecureKeyStore
) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val moshi: Moshi = Moshi.Builder()
        .addLast(KotlinJsonAdapterFactory())
        .build()

    private val configAdapter = moshi.adapter(PolicyConfig::class.java)

    /**
     * Optional provider for a certificate-pinned OkHttpClient.
     * Set by CryptoShield module when registered.
     */
    var secureHttpClientProvider: lk.paymedia.pmss.core.network.SecureHttpClientProvider? = null

    private val httpClient: OkHttpClient
        get() = secureHttpClientProvider?.getSecureClient() ?: fallbackHttpClient

    private val fallbackHttpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(CONNECTION_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        .readTimeout(READ_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        .build()

    private val _configState = MutableStateFlow(PolicyConfig.default())

    /**
     * Observable state flow of the current [PolicyConfig].
     *
     * Modules and the orchestrator can collect this flow to react
     * to policy changes in real time.
     */
    val configState: StateFlow<PolicyConfig> = _configState.asStateFlow()

    /**
     * Returns the current policy configuration snapshot.
     */
    val currentConfig: PolicyConfig
        get() = _configState.value

    /**
     * Optional [EventReporter] used to emit `ThreatEvent`s when a
     * malformed or signature-invalid kill switch payload is observed.
     *
     * When `null`, kill-switch anomaly detection still logs at the
     * appropriate level but no event is emitted through the signing
     * and reporting pipeline. This field is expected to be wired by
     * [lk.paymedia.pmss.core.PMSS] after the [EventReporter] has been
     * constructed; tests may inject a mock directly.
     */
    var eventReporter: EventReporter? = null

    /**
     * Device hash used when emitting kill-switch anomaly threat events.
     * Must be set by the orchestrator once available. Defaults to an
     * empty string so that emitted events remain well-formed even if
     * the orchestrator has not wired this yet.
     */
    var deviceHash: String = ""

    /**
     * Session hash used when emitting kill-switch anomaly threat events.
     * Must be set by the orchestrator once available.
     */
    var sessionHash: String = ""

    /**
     * SDK version used when emitting kill-switch anomaly threat events.
     */
    var sdkVersion: String = "1.0.0"

    /**
     * Optional handler for OTA signature updates.
     *
     * When set, the [ConfigManager] will fetch threat signatures from
     * the backend during each poll cycle and deliver the verified
     * payload to this handler. If `null`, signature fetching is skipped.
     */
    var signatureUpdateHandler: SignatureUpdateHandler? = null

    @Volatile
    private var isRunning = false

    // --- Exponential backoff state ---
    @Volatile
    private var consecutiveFailures = 0

    @Volatile
    private var currentBackoffMs = POLL_INTERVAL_MS

    // --- Circuit breaker state ---
    enum class CircuitState { CLOSED, OPEN, HALF_OPEN }

    @Volatile
    private var circuitState = CircuitState.CLOSED

    @Volatile
    private var circuitOpenedAt = 0L

    /**
     * Encrypted shared preferences for caching configuration locally.
     */
    private val prefs: SharedPreferences by lazy {
        try {
            androidx.security.crypto.EncryptedSharedPreferences.create(
                PREFS_FILE_NAME,
                androidx.security.crypto.MasterKeys.getOrCreate(
                    androidx.security.crypto.MasterKeys.AES256_GCM_SPEC
                ),
                context,
                androidx.security.crypto.EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                androidx.security.crypto.EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            )
        } catch (t: Throwable) {
            // Includes ExceptionInInitializerError thrown by MasterKeys
            // when AndroidKeystore is unavailable (e.g. JVM unit tests).
            PMSSLogger.w(TAG, "Failed to create encrypted prefs, falling back to standard: ${t.javaClass.simpleName}")
            context.getSharedPreferences(PREFS_FILE_NAME, Context.MODE_PRIVATE)
        }
    }

    /**
     * Starts the config manager.
     *
     * Loads the cached configuration, then begins periodic polling
     * for updates from the config service.
     */
    fun start() {
        if (isRunning) return
        isRunning = true

        // Load cached config first
        loadCachedConfig()

        // In offline mode, use defaults only — no network operations
        if (sdkConfig.offlineMode) {
            PMSSLogger.i(TAG, "ConfigManager started in offline mode (no backend)")
            return
        }

        // Start periodic polling with exponential backoff and circuit breaker
        scope.launch {
            // Initial fetch
            handlePollResult(fetchAndApplyConfig())
            fetchAndApplySignatures()

            // Periodic polling loop
            while (isActive) {
                val jitterMs = ((-JITTER_RANGE_MS..JITTER_RANGE_MS).random())
                val sleepMs = currentBackoffMs + jitterMs

                delay(sleepMs.coerceAtLeast(1000L))

                // Circuit breaker: skip polling while open
                if (circuitState == CircuitState.OPEN) {
                    val elapsed = System.currentTimeMillis() - circuitOpenedAt
                    if (elapsed < CIRCUIT_OPEN_DURATION_MS) {
                        PMSSLogger.d(
                            TAG,
                            "Circuit OPEN, skipping poll (${(CIRCUIT_OPEN_DURATION_MS - elapsed) / 1000}s remaining)"
                        )
                        continue
                    }
                    // Transition to half-open: try a single request
                    circuitState = CircuitState.HALF_OPEN
                    PMSSLogger.i(TAG, "Circuit breaker transitioning to HALF_OPEN")
                }

                val result = fetchAndApplyConfig()
                handlePollResult(result)
                fetchAndApplySignatures()
            }
        }

        PMSSLogger.i(TAG, "ConfigManager started")
    }

    /**
     * Stops the config manager and cancels background polling.
     */
    fun stop() {
        isRunning = false
        scope.coroutineContext.cancelChildren()
        consecutiveFailures = 0
        currentBackoffMs = POLL_INTERVAL_MS
        circuitState = CircuitState.CLOSED
        PMSSLogger.i(TAG, "ConfigManager stopped")
    }

    /**
     * Forces an immediate refresh of the policy configuration
     * from the config service.
     *
     * @return The refreshed [PolicyConfig], or `null` if the refresh failed.
     */
    suspend fun forceRefresh(): PolicyConfig? {
        if (sdkConfig.offlineMode) {
            PMSSLogger.d(TAG, "Force refresh skipped in offline mode")
            return currentConfig
        }
        return withContext(Dispatchers.IO) {
            fetchAndApplyConfig()
        }
    }

    /**
     * Handles the result of a config poll, updating backoff and circuit breaker state.
     */
    private fun handlePollResult(result: PolicyConfig?) {
        if (result != null) {
            // Success: reset backoff and close circuit
            if (consecutiveFailures > 0) {
                PMSSLogger.i(TAG, "Config fetch succeeded after $consecutiveFailures failures, resetting backoff")
            }
            consecutiveFailures = 0
            currentBackoffMs = POLL_INTERVAL_MS
            if (circuitState != CircuitState.CLOSED) {
                PMSSLogger.i(TAG, "Circuit breaker transitioning to CLOSED")
                circuitState = CircuitState.CLOSED
            }
        } else {
            // Failure: increment and apply exponential backoff
            consecutiveFailures++
            currentBackoffMs = (currentBackoffMs * 2).coerceAtMost(MAX_BACKOFF_MS)
            PMSSLogger.w(
                TAG,
                "Config fetch failed (attempt $consecutiveFailures), next retry in ${currentBackoffMs / 1000}s"
            )

            // Circuit breaker: open after threshold consecutive failures
            if (consecutiveFailures >= CIRCUIT_OPEN_THRESHOLD && circuitState != CircuitState.OPEN) {
                circuitState = CircuitState.OPEN
                circuitOpenedAt = System.currentTimeMillis()
                PMSSLogger.w(
                    TAG,
                    "Circuit breaker OPEN after $consecutiveFailures consecutive failures " +
                        "(cooldown ${CIRCUIT_OPEN_DURATION_MS / 1000}s)"
                )
            }

            // If half-open attempt failed, go back to open
            if (circuitState == CircuitState.HALF_OPEN) {
                circuitState = CircuitState.OPEN
                circuitOpenedAt = System.currentTimeMillis()
                PMSSLogger.w(TAG, "Half-open probe failed, circuit breaker returning to OPEN")
            }
        }
    }

    /**
     * Fetches the policy configuration from the config service,
     * validates the signature, and applies it if valid.
     *
     * @return The applied [PolicyConfig], or `null` if fetch/validation failed.
     */
    private fun fetchAndApplyConfig(): PolicyConfig? {
        val url = "${sdkConfig.configUrl}/policy/${sdkConfig.appId}"

        val request = Request.Builder()
            .url(url)
            .get()
            .addHeader("Authorization", "Bearer ${sdkConfig.apiKey}")
            .addHeader("X-PMSS-App-Id", sdkConfig.appId)
            .build()

        return try {
            httpClient.newCall(request).execute().use { response ->
                if (!response.isSuccessful) {
                    PMSSLogger.w(TAG, "Config fetch failed: HTTP ${response.code}")
                    return null
                }

                val body = response.body?.string() ?: return null
                val signature = response.header(SIGNATURE_HEADER)

                // Validate signature if present
                if (signature != null) {
                    if (!validateSignature(body, signature)) {
                        PMSSLogger.e(TAG, "Config signature validation failed, rejecting payload")
                        return null
                    }
                } else {
                    PMSSLogger.w(TAG, "Config response missing signature header")
                    // In production, reject unsigned configs
                    if (sdkConfig.environment == PMSSConfig.Environment.PRODUCTION) {
                        PMSSLogger.e(TAG, "Unsigned config rejected in production mode")
                        return null
                    }
                }

                // Parse and apply
                val config = configAdapter.fromJson(body)
                if (config != null) {
                    applyConfig(config)
                    cacheConfig(body, signature)
                    PMSSLogger.i(TAG, "Policy config updated to version ${config.version}")

                    // Check for embedded kill switch payload
                    processKillSwitch(body)

                    config
                } else {
                    PMSSLogger.e(TAG, "Failed to parse config response")
                    null
                }
            }
        } catch (e: IOException) {
            PMSSLogger.w(TAG, "Config fetch failed: ${e.message}")
            null
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Config fetch error", e)
            null
        }
    }

    /**
     * Fetches OTA threat signatures from the backend and delivers
     * them to the registered [signatureUpdateHandler].
     *
     * This method is a no-op when no handler is registered, allowing
     * signature fetching to be entirely optional.
     *
     * The response is HMAC-verified using the same mechanism as
     * policy config before being passed to the handler.
     */
    private fun fetchAndApplySignatures() {
        val handler = signatureUpdateHandler ?: return

        val url = "${sdkConfig.configUrl}/signatures/${sdkConfig.appId}"

        val request = Request.Builder()
            .url(url)
            .get()
            .addHeader("Authorization", "Bearer ${sdkConfig.apiKey}")
            .addHeader("X-PMSS-App-Id", sdkConfig.appId)
            .build()

        try {
            httpClient.newCall(request).execute().use { response ->
                if (!response.isSuccessful) {
                    PMSSLogger.w(TAG, "Signature fetch failed: HTTP ${response.code}")
                    return
                }

                val body = response.body?.string() ?: return
                val signature = response.header(SIGNATURE_HEADER)

                // Validate signature if present
                if (signature != null) {
                    if (!validateSignature(body, signature)) {
                        PMSSLogger.e(TAG, "Signature payload HMAC validation failed, rejecting")
                        return
                    }
                } else {
                    PMSSLogger.w(TAG, "Signature response missing HMAC header")
                    if (sdkConfig.environment == PMSSConfig.Environment.PRODUCTION) {
                        PMSSLogger.e(TAG, "Unsigned signature payload rejected in production mode")
                        return
                    }
                }

                // Deliver verified payload to handler
                val applied = handler.onSignaturePayload(body)
                if (applied) {
                    PMSSLogger.i(TAG, "OTA signature update applied successfully")
                } else {
                    PMSSLogger.d(TAG, "Signature update not applied (already up-to-date or invalid)")
                }
            }
        } catch (e: IOException) {
            PMSSLogger.w(TAG, "Signature fetch failed: ${e.message}")
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Signature fetch error", e)
        }
    }

    /**
     * Validates the ECDSA P-256 signature of a config payload (F3).
     *
     * The signature is produced by the backend's persistent ECDSA
     * private key and verified here against the public key embedded
     * in the SDK at per-tenant build time (see [ConfigSignatureVerifier]).
     * The function signature is preserved so the F5 cached-config
     * re-verification path continues to work unchanged.
     *
     * @param payload The JSON payload string.
     * @param signature Base64-encoded DER ECDSA signature.
     * @return `true` if the signature is valid.
     */
    private fun validateSignature(payload: String, signature: String): Boolean {
        return ConfigSignatureVerifier.verify(
            payload.toByteArray(Charsets.UTF_8),
            signature
        )
    }

    /**
     * Applies a validated policy configuration.
     */
    private fun applyConfig(config: PolicyConfig) {
        _configState.value = config
    }

    /**
     * Caches the raw config JSON and its signature in encrypted shared
     * preferences so that [loadCachedConfig] can re-verify integrity on
     * the next cold start.
     *
     * If [signature] is `null` (e.g. non-production unsigned payload was
     * accepted), the cache is NOT persisted — an unsigned cache entry
     * would be indistinguishable from a tampered one on next load, and
     * the fetch path will repopulate from the network anyway (F5).
     */
    private fun cacheConfig(configJson: String, signature: String?) {
        if (signature == null) {
            PMSSLogger.d(TAG, "Skipping cache write: config was accepted without signature")
            return
        }
        try {
            prefs.edit()
                .putString(PREF_KEY_CONFIG, configJson)
                .putString(PREF_KEY_SIGNATURE, signature)
                .putLong(PREF_KEY_TIMESTAMP, System.currentTimeMillis())
                .apply()
            PMSSLogger.d(TAG, "Config cached locally (with signature)")
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to cache config", e)
        }
    }

    /**
     * Loads the cached configuration from encrypted shared preferences
     * and re-verifies its HMAC signature before applying it (F5).
     *
     * Prior to F5 the cache was applied blind on every cold start; an
     * attacker with in-process access on a rooted device could overwrite
     * the encrypted prefs contents and have an arbitrary policy silently
     * activated. The signature is now re-checked using the exact same
     * [validateSignature] path used at network-fetch time.
     *
     * Discard reasons:
     * - Missing JSON or signature (legacy pre-F5 cache)      → INFO, migrate
     * - Signature verification fails AND cache is older than
     *   [STALE_KEY_THRESHOLD_MS] (likely a rotated HMAC key) → INFO, discard
     * - Signature verification fails on a recent cache       → WARN +
     *   CONFIG_TAMPERING/HIGH/REPORT event
     */
    private fun loadCachedConfig() {
        try {
            val cachedJson = prefs.getString(PREF_KEY_CONFIG, null)
            val cachedSignature = prefs.getString(PREF_KEY_SIGNATURE, null)
            val cachedTimestamp = prefs.getLong(PREF_KEY_TIMESTAMP, 0L)

            if (cachedJson == null && cachedSignature == null) {
                // No cache at all — normal first run.
                return
            }

            if (cachedJson == null || cachedSignature == null) {
                // Legacy pre-F5 entry written without a stored signature,
                // or the user downgraded/re-installed. We refuse to apply
                // unsigned cached policy (F5).
                PMSSLogger.i(TAG, "Migrating cache format, discarding legacy entry")
                clearCache()
                return
            }

            // Age check first — keeps existing "expired" behaviour.
            val age = System.currentTimeMillis() - cachedTimestamp
            if (age > MAX_CACHE_AGE_MS) {
                PMSSLogger.w(TAG, "Cached config expired (age: ${age / 1000}s)")
                clearCache()
                return
            }

            // Re-verify signature using the same path as the network fetch.
            if (!validateSignature(cachedJson, cachedSignature)) {
                if (age > STALE_KEY_THRESHOLD_MS) {
                    // Most likely caused by a legitimate HMAC key rotation
                    // rather than on-device tampering — downgrade to INFO
                    // and let the fetch path pull a fresh copy.
                    PMSSLogger.i(
                        TAG,
                        "Cached config signature mismatch on stale cache " +
                            "(age: ${age / 1000}s) — treating as rotated key, discarding"
                    )
                } else {
                    PMSSLogger.w(
                        TAG,
                        "Cached config signature invalid (age: ${age / 1000}s) — " +
                            "possible on-device tampering, discarding"
                    )
                    emitCacheTamperEvent(age)
                }
                clearCache()
                return
            }

            val config = configAdapter.fromJson(cachedJson)
            if (config != null) {
                applyConfig(config)
                PMSSLogger.i(TAG, "Loaded cached config version ${config.version}")
            }
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to load cached config", e)
        }
    }

    /**
     * Removes every key this manager writes into the encrypted prefs.
     */
    private fun clearCache() {
        try {
            prefs.edit()
                .remove(PREF_KEY_CONFIG)
                .remove(PREF_KEY_SIGNATURE)
                .remove(PREF_KEY_TIMESTAMP)
                .apply()
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to clear cached config", e)
        }
    }

    /**
     * Emits a CONFIG_TAMPERING threat event for an invalid cached-policy
     * signature detected during cold start. Falls back to a debug log
     * when no [EventReporter] has been wired (F14 plumbing).
     */
    private fun emitCacheTamperEvent(cacheAgeMs: Long) {
        val reporter = eventReporter
        if (reporter == null) {
            PMSSLogger.d(
                TAG,
                "Cache tamper detected but no EventReporter wired " +
                    "(cache_age_ms=$cacheAgeMs)"
            )
            return
        }
        try {
            val event = ThreatEvent(
                timestamp = java.time.Instant.now().toString(),
                appId = sdkConfig.appId,
                deviceHash = deviceHash,
                sessionHash = sessionHash,
                module = PMSSModuleType.ORCHESTRATION,
                threatClass = ThreatClass.CONFIG_TAMPERING,
                severity = Severity.HIGH,
                actionTaken = PMSSAction.REPORT,
                osVersion = android.os.Build.VERSION.RELEASE ?: "unknown",
                sdkVersion = sdkVersion,
                offenderPkg = "config_cache:signature_invalid",
                riskScore = 0
            )
            reporter.report(event)
            PMSSLogger.d(TAG, "Emitted cache-tamper CONFIG_TAMPERING event")
        } catch (e: Exception) {
            // Never let reporting failure disrupt SDK bring-up.
            PMSSLogger.w(TAG, "Failed to emit cache-tamper event", e)
        }
    }

    /**
     * Extracts and verifies a kill switch payload from the config response.
     * The backend embeds it as a "kill_switch" field in the JSON.
     *
     * ## Three-way outcome
     *
     * This method explicitly distinguishes three outcomes to prevent an
     * attacker from silently suppressing a legitimate kill switch by
     * injecting a malformed `kill_switch` field (F14):
     *
     *  1. **Absent** — No `kill_switch` field at all. Logged at DEBUG;
     *     no event emitted.
     *  2. **Present but malformed** — `kill_switch` exists but parse or
     *     required-subfield extraction fails. Logged at WARN with only
     *     the exception class + message (never the full signed payload,
     *     signature or nonce). A [ThreatEvent] with
     *     [ThreatClass.CONFIG_TAMPERING] (severity HIGH, action REPORT)
     *     is emitted through the normal signing pipeline when an
     *     [eventReporter] is wired.
     *  3. **Present but signature-invalid** — Well-formed payload whose
     *     verifier result is anything other than `VALID`. Logged at
     *     ERROR (or WARN for benign mismatches like `APP_ID_MISMATCH`)
     *     and emitted as [ThreatClass.CONFIG_TAMPERING] with severity
     *     `CRITICAL` and action `REPORT` on signature / replay failures.
     *  4. **Present and valid** — Existing apply path (logged at INFO).
     *
     * ## Redaction rules
     *
     * - Never log the raw `payload`, `signature`, `nonce`, or any
     *   field of the signed kill-switch map at WARN/ERROR level.
     * - Safe to log: overall response body length, observed top-level
     *   field names of the `kill_switch` map, the exception class name
     *   and short message.
     */
    internal fun processKillSwitch(responseBody: String) {
        // Step 1: detect presence of a `kill_switch` field.
        val json = try {
            moshi.adapter(Map::class.java).fromJson(responseBody)
        } catch (e: Exception) {
            // Whole body unparseable — not a kill-switch specific concern,
            // leave it to the outer config parser to surface.
            PMSSLogger.d(TAG, "Config body not a JSON object while scanning for kill switch")
            return
        }

        if (json == null || !json.containsKey("kill_switch")) {
            // Outcome 1: Absent — normal, quiet debug log.
            PMSSLogger.d(TAG, "No kill switch in config response (normal)")
            return
        }

        val killSwitchRaw = json["kill_switch"]

        // Step 2: shape validation — must be a JSON object with the
        // required `payload` and `signature` string subfields.
        val shapeError: String? = when {
            killSwitchRaw !is Map<*, *> ->
                "kill_switch field is not a JSON object (type=${killSwitchRaw?.javaClass?.simpleName})"
            killSwitchRaw["payload"] !is String ->
                "kill_switch.payload missing or not a string"
            killSwitchRaw["signature"] !is String ->
                "kill_switch.signature missing or not a string"
            else -> null
        }

        if (shapeError != null) {
            // Outcome 2: Malformed. Log observed (redacted) field names.
            val observedFields = (killSwitchRaw as? Map<*, *>)?.keys?.joinToString(",") {
                it?.toString() ?: "null"
            } ?: "<non-object>"
            PMSSLogger.w(
                TAG,
                "Kill switch payload is malformed and cannot be processed: " +
                    "$shapeError (observed_fields=[$observedFields], " +
                    "body_len=${responseBody.length})"
            )
            emitKillSwitchAnomaly(
                reason = "malformed",
                severity = Severity.HIGH,
                detail = shapeError
            )
            return
        }

        @Suppress("UNCHECKED_CAST")
        val killSwitchMap = killSwitchRaw as Map<String, Any>
        val payload = killSwitchMap["payload"] as String
        val signature = killSwitchMap["signature"] as String

        val signed = try {
            lk.paymedia.pmss.core.killswitch.SignedKillSwitch(
                payload = payload,
                signature = signature
            )
        } catch (e: Exception) {
            PMSSLogger.w(
                TAG,
                "Kill switch payload is malformed and cannot be processed: " +
                    "SignedKillSwitch construction failed " +
                    "(${e.javaClass.simpleName}: ${e.message})"
            )
            emitKillSwitchAnomaly(
                reason = "malformed",
                severity = Severity.HIGH,
                detail = "construction_error:${e.javaClass.simpleName}"
            )
            return
        }

        // Step 3: verify signature + semantic validity.
        val result = try {
            val verifier = lk.paymedia.pmss.core.killswitch.KillSwitchVerifier.getInstance()
            verifier.verify(
                signedPayload = signed,
                currentAppId = sdkConfig.appId,
                currentSdkVersion = sdkVersion
            )
        } catch (e: Exception) {
            PMSSLogger.w(
                TAG,
                "Kill switch payload is malformed and cannot be processed: " +
                    "verifier threw ${e.javaClass.simpleName}: ${e.message}"
            )
            emitKillSwitchAnomaly(
                reason = "malformed",
                severity = Severity.HIGH,
                detail = "verifier_exception:${e.javaClass.simpleName}"
            )
            return
        }

        when (result) {
            lk.paymedia.pmss.core.killswitch.KillSwitchVerifier.VerificationResult.VALID -> {
                // Outcome 4: valid — existing behaviour.
                PMSSLogger.i(TAG, "Kill switch verification result: $result")
            }

            lk.paymedia.pmss.core.killswitch.KillSwitchVerifier.VerificationResult.INVALID_SIGNATURE,
            lk.paymedia.pmss.core.killswitch.KillSwitchVerifier.VerificationResult.REPLAY_DETECTED -> {
                // Outcome 3: well-formed but signature/replay failure.
                PMSSLogger.e(
                    TAG,
                    "Kill switch verification failed: $result — possible tampering or replay"
                )
                emitKillSwitchAnomaly(
                    reason = "signature_invalid",
                    severity = Severity.CRITICAL,
                    detail = result.name
                )
            }

            lk.paymedia.pmss.core.killswitch.KillSwitchVerifier.VerificationResult.MALFORMED_PAYLOAD -> {
                // Verifier-level malformation (payload decodes but fails schema).
                PMSSLogger.w(
                    TAG,
                    "Kill switch payload is malformed and cannot be processed: " +
                        "verifier reported $result"
                )
                emitKillSwitchAnomaly(
                    reason = "malformed",
                    severity = Severity.HIGH,
                    detail = result.name
                )
            }

            else -> {
                // Benign / environmental mismatches (app id, version, expiry).
                // These are not tampering indicators on their own, so keep
                // the existing INFO-level log and do not emit an event.
                PMSSLogger.i(TAG, "Kill switch verification result: $result")
            }
        }
    }

    /**
     * Builds and reports a [ThreatEvent] describing a kill-switch anomaly.
     *
     * The event goes through the normal [EventReporter] pipeline, which
     * signs it with HMAC-SHA256 before queuing or transmission. No
     * payload, signature, or nonce material is ever included — only the
     * short classification strings prepared by the caller.
     */
    private fun emitKillSwitchAnomaly(
        reason: String,
        severity: Severity,
        detail: String
    ) {
        val reporter = eventReporter
        if (reporter == null) {
            PMSSLogger.d(
                TAG,
                "Kill switch anomaly detected (reason=$reason) but no EventReporter wired"
            )
            return
        }
        try {
            val event = ThreatEvent(
                timestamp = java.time.Instant.now().toString(),
                appId = sdkConfig.appId,
                deviceHash = deviceHash,
                sessionHash = sessionHash,
                module = PMSSModuleType.ORCHESTRATION,
                threatClass = ThreatClass.CONFIG_TAMPERING,
                severity = severity,
                actionTaken = PMSSAction.REPORT,
                osVersion = android.os.Build.VERSION.RELEASE ?: "unknown",
                sdkVersion = sdkVersion,
                offenderPkg = "kill_switch:$reason",
                riskScore = 0
            )
            reporter.report(event)
            PMSSLogger.d(
                TAG,
                "Emitted kill-switch anomaly event (reason=$reason, detail=$detail)"
            )
        } catch (e: Exception) {
            // Do not let event emission failure propagate into the
            // config-fetch loop.
            PMSSLogger.w(TAG, "Failed to emit kill-switch anomaly event", e)
        }
    }

    companion object {
        private const val TAG = "ConfigManager"

        /** Polling interval for config updates (5 minutes). */
        private const val POLL_INTERVAL_MS = 5 * 60 * 1000L

        /** Maximum age of cached config before it is considered stale (24 hours). */
        private const val MAX_CACHE_AGE_MS = 24 * 60 * 60 * 1000L

        /** Encrypted shared preferences file name. */
        private const val PREFS_FILE_NAME = "pmss_config_cache"

        /** Preference key for the cached config JSON. */
        private const val PREF_KEY_CONFIG = "policy_config"

        /** Preference key for the HMAC signature of the cached config (F5). */
        private const val PREF_KEY_SIGNATURE = "policy_config_signature"

        /** Preference key for the cache timestamp. */
        private const val PREF_KEY_TIMESTAMP = "config_timestamp"

        /**
         * Age above which a cached-config signature mismatch is considered
         * the result of a legitimate HMAC key rotation rather than on-device
         * tampering (30 days). Used only to decide log severity / event
         * emission — the cache is discarded either way.
         */
        private const val STALE_KEY_THRESHOLD_MS = 30L * 24L * 60L * 60L * 1000L

        /** HTTP header containing the HMAC signature of the response body. */
        private const val SIGNATURE_HEADER = "X-PMSS-Signature"

        /** Maximum backoff interval (60 minutes). */
        private const val MAX_BACKOFF_MS = 60 * 60 * 1000L

        /** Random jitter range applied to each poll interval (±30 seconds). */
        private const val JITTER_RANGE_MS = 30 * 1000L

        /** Number of consecutive failures before the circuit breaker opens. */
        private const val CIRCUIT_OPEN_THRESHOLD = 3

        /** Duration the circuit breaker stays open before a half-open probe (15 minutes). */
        private const val CIRCUIT_OPEN_DURATION_MS = 15 * 60 * 1000L

        /** HTTP connection timeout. */
        private const val CONNECTION_TIMEOUT_SECONDS = 10L

        /** HTTP read timeout. */
        private const val READ_TIMEOUT_SECONDS = 15L
    }
}
