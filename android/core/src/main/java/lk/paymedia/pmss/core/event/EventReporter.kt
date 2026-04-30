/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.event

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import com.squareup.moshi.Moshi
import com.squareup.moshi.kotlin.reflect.KotlinJsonAdapterFactory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import lk.paymedia.pmss.core.PMSSConfig
import lk.paymedia.pmss.core.enforcement.ActionEnforcer
import lk.paymedia.pmss.core.models.ThreatEvent
import lk.paymedia.pmss.core.security.SecureKeyStore
import lk.paymedia.pmss.core.util.HmacUtil
import lk.paymedia.pmss.core.util.PMSSLogger
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.util.concurrent.TimeUnit

/**
 * Handles threat event signing, queuing, and delivery to the PayMedia
 * backend telemetry service.
 *
 * ## Event Lifecycle
 *
 * 1. A module detects a threat and calls [report].
 * 2. The event is signed with HMAC-SHA256 using a device-bound key.
 * 3. If online, the event is immediately sent via HTTPS POST.
 * 4. If offline (or delivery fails), the event is buffered in the
 *    encrypted [EventQueue] for later delivery.
 * 5. A background flush job periodically retries queued events.
 *
 * ## Delivery Guarantees
 *
 * The reporter provides **at-least-once** delivery semantics. Events
 * may be delivered more than once if a network failure occurs after
 * the server accepts the event but before the client receives the
 * acknowledgement.
 *
 * ## Thread Safety
 *
 * All public methods are thread-safe. Event reporting uses Kotlin
 * coroutines with a dedicated [CoroutineScope].
 *
 * @param context The application [Context].
 * @param config The SDK configuration.
 * @param secureKeyStore The secure key store for HMAC signing.
 * @param eventQueue The encrypted event queue for offline buffering.
 */
class EventReporter(
    private val context: Context,
    private val config: PMSSConfig,
    private val secureKeyStore: SecureKeyStore,
    private val eventQueue: EventQueue
) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val reportMutex = Mutex()

    private val moshi: Moshi = Moshi.Builder()
        .addLast(KotlinJsonAdapterFactory())
        .build()

    private val eventAdapter = moshi.adapter(ThreatEvent::class.java)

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
        .writeTimeout(WRITE_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        .retryOnConnectionFailure(true)
        .build()

    @Volatile
    private var isRunning = false

    /**
     * Starts the event reporter, including the background queue
     * flush job.
     */
    fun start() {
        if (isRunning) return
        isRunning = true

        // In offline mode, skip the flush job — events stay queued locally
        if (config.offlineMode) {
            PMSSLogger.i(TAG, "EventReporter started in offline mode (local queue only)")
            return
        }

        // Start periodic flush of queued events
        scope.launch {
            while (isActive) {
                delay(FLUSH_INTERVAL_MS)
                flushQueue()
            }
        }

        PMSSLogger.i(TAG, "EventReporter started")
    }

    /**
     * Stops the event reporter and cancels background jobs.
     * Queued events are preserved for the next session.
     */
    fun stop() {
        isRunning = false
        scope.coroutineContext.cancelChildren()
        PMSSLogger.i(TAG, "EventReporter stopped")
    }

    /**
     * Reports a threat event.
     *
     * The event is signed with HMAC-SHA256, then either delivered
     * immediately (if online) or queued for later delivery.
     *
     * This method is non-blocking and returns immediately. The
     * actual delivery happens asynchronously.
     *
     * @param event The [ThreatEvent] to report.
     * @param shouldReport If `false`, enforcement (onThreat callback +
     *        [ActionEnforcer]) still runs but the event is NOT signed,
     *        queued, or delivered to the backend. Used to honour
     *        [lk.paymedia.pmss.core.policy.PolicyDecision.shouldReport]
     *        when a detection is within its cooldown window — local
     *        enforcement stays consistent while backend telemetry is
     *        suppressed to prevent flooding. Defaults to `true` to
     *        preserve backward compatibility for callers that have
     *        not yet been updated to honour the cooldown flag.
     */
    @JvmOverloads
    fun report(event: ThreatEvent, shouldReport: Boolean = true) {
        scope.launch {
            reportMutex.withLock {
                try {
                    // Sign the event only when we actually plan to transmit it.
                    // The signed copy is also passed to callbacks/enforcement so
                    // downstream consumers see a consistent object either way.
                    val signedEvent = if (shouldReport) signEvent(event) else event

                    // Notify the threat callback on the main thread
                    config.onThreat?.let { callback ->
                        kotlinx.coroutines.withContext(Dispatchers.Main) {
                            try {
                                callback(signedEvent)
                            } catch (e: Exception) {
                                PMSSLogger.e(TAG, "onThreat callback error", e)
                            }
                        }
                    }

                    // Enforce the policy action (WARN/BLOCK/KILL) regardless of
                    // whether we are reporting — suppressing telemetry during a
                    // cooldown window MUST NOT bypass enforcement.
                    kotlinx.coroutines.withContext(Dispatchers.Main) {
                        try {
                            ActionEnforcer.enforce(signedEvent)
                        } catch (e: Exception) {
                            PMSSLogger.e(TAG, "Action enforcement error", e)
                        }
                    }

                    // Cooldown-suppressed: enforcement applied, skip transmission.
                    if (!shouldReport) {
                        PMSSLogger.d(TAG, "Event reporting suppressed (cooldown): ${event.eventId}")
                        return@withLock
                    }

                    val eventJson = eventAdapter.toJson(signedEvent)

                    // In offline mode, queue locally without attempting delivery
                    if (config.offlineMode) {
                        eventQueue.enqueue(eventJson)
                        PMSSLogger.d(TAG, "Event queued (offline mode): ${event.eventId}")
                        return@withLock
                    }

                    // Attempt immediate delivery if online
                    if (isNetworkAvailable()) {
                        val delivered = deliverEvent(eventJson)
                        if (!delivered) {
                            // Queue for retry
                            eventQueue.enqueue(eventJson)
                            PMSSLogger.d(TAG, "Event queued for retry: ${event.eventId}")
                        } else {
                            PMSSLogger.d(TAG, "Event delivered: ${event.eventId}")
                        }
                    } else {
                        // Queue for later delivery
                        eventQueue.enqueue(eventJson)
                        PMSSLogger.d(TAG, "Event queued (offline): ${event.eventId}")
                    }
                } catch (e: Exception) {
                    PMSSLogger.e(TAG, "Failed to report event: ${event.eventId}", e)
                    // Best effort: try to queue even if signing fails
                    try {
                        val eventJson = eventAdapter.toJson(event)
                        eventQueue.enqueue(eventJson)
                    } catch (qe: Exception) {
                        PMSSLogger.e(TAG, "Failed to queue event: ${event.eventId}", qe)
                    }
                }
            }
        }
    }

    /**
     * Immediately flushes all queued events.
     *
     * Error handling strategy per event:
     * - Network timeout/connection error: skip event, re-queue, continue to next
     * - 5xx server error: stop flush entirely, retry next cycle (backend is down)
     * - 4xx client error: drop the event permanently (it will never succeed)
     * - Success: continue to next event
     *
     * Before flushing, enforces max queue size ([MAX_QUEUE_SIZE]) by dropping
     * oldest events, and drops events older than [MAX_EVENT_AGE_MS].
     */
    fun flushQueue() {
        scope.launch {
            if (!isNetworkAvailable()) {
                PMSSLogger.d(TAG, "Flush skipped: no network")
                return@launch
            }

            // Enforce max queue size — drop oldest when over limit
            val queueSize = eventQueue.size()
            if (queueSize > MAX_QUEUE_SIZE) {
                val overflow = queueSize - MAX_QUEUE_SIZE
                val dropped = eventQueue.dequeueBatch(overflow)
                PMSSLogger.w(TAG, "Queue overflow: dropped ${dropped.size} oldest events (limit $MAX_QUEUE_SIZE)")
            }

            // Purge stale events older than MAX_EVENT_AGE_MS
            purgeStaleEvents()

            val batchSize = FLUSH_BATCH_SIZE
            var flushed = 0

            while (true) {
                val batch = eventQueue.dequeueBatch(batchSize)
                if (batch.isEmpty()) break

                for (eventJson in batch) {
                    val result = deliverEventWithStatus(eventJson)
                    when (result) {
                        DeliveryResult.SUCCESS -> {
                            flushed++
                        }
                        DeliveryResult.SERVER_ERROR -> {
                            // 5xx: backend is down, stop flushing, re-queue this event
                            eventQueue.enqueue(eventJson)
                            PMSSLogger.w(TAG, "Server error (5xx), stopping flush. $flushed events delivered")
                            return@launch
                        }
                        DeliveryResult.CLIENT_ERROR -> {
                            // 4xx: drop the event permanently — it will never succeed
                            PMSSLogger.w(TAG, "Client error (4xx), dropping event permanently")
                        }
                        DeliveryResult.NETWORK_ERROR -> {
                            // Transient network error: re-queue and continue to next event
                            eventQueue.enqueue(eventJson)
                            PMSSLogger.d(TAG, "Network error, re-queued event, continuing flush")
                        }
                    }
                }
            }

            if (flushed > 0) {
                PMSSLogger.i(TAG, "Flushed $flushed queued events")
            }
        }
    }

    /**
     * Purges events older than [MAX_EVENT_AGE_MS] from the queue.
     * Events contain a timestamp field; those beyond the age limit are dropped.
     */
    private fun purgeStaleEvents() {
        try {
            val cutoff = System.currentTimeMillis() - MAX_EVENT_AGE_MS
            val purged = eventQueue.purgeOlderThan(cutoff)
            if (purged > 0) {
                PMSSLogger.i(TAG, "Purged $purged stale events (older than ${MAX_EVENT_AGE_MS / 3600000}h)")
            }
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to purge stale events", e)
        }
    }

    /**
     * Returns the number of events currently queued for delivery.
     *
     * @return The queue size.
     */
    fun pendingEventCount(): Int = eventQueue.size()

    /**
     * Signs a [ThreatEvent] with HMAC-SHA256 using the device-bound key.
     *
     * @param event The event to sign.
     * @return A new [ThreatEvent] with the [ThreatEvent.hmacSha256] field populated.
     */
    private fun signEvent(event: ThreatEvent): ThreatEvent {
        val payload = event.toSignablePayload().toByteArray(Charsets.UTF_8)

        val hmacKey = secureKeyStore.getOrCreateHmacKey(SecureKeyStore.KEY_ALIAS_EVENT_HMAC)
        val signature = HmacUtil.sign(hmacKey, payload)
        val signatureHex = signature.joinToString("") { "%02x".format(it) }

        return event.withSignature(signatureHex)
    }

    /**
     * Classification of event delivery outcomes for the flush loop.
     */
    private enum class DeliveryResult {
        SUCCESS,
        SERVER_ERROR,
        CLIENT_ERROR,
        NETWORK_ERROR
    }

    /**
     * Delivers an event JSON payload to the backend via HTTPS POST,
     * returning a classified [DeliveryResult] for the flush loop.
     */
    private fun deliverEventWithStatus(eventJson: String): DeliveryResult {
        val url = "${config.configUrl}/events"
        val body = eventJson.toRequestBody(JSON_MEDIA_TYPE)

        val request = Request.Builder()
            .url(url)
            .post(body)
            .addHeader("Authorization", "Bearer ${config.apiKey}")
            .addHeader("X-PMSS-App-Id", config.appId)
            .addHeader("X-PMSS-SDK-Version", lk.paymedia.pmss.core.BuildConfig.PMSS_SDK_VERSION)
            .addHeader("Content-Type", "application/json")
            .build()

        return try {
            httpClient.newCall(request).execute().use { response ->
                when {
                    response.isSuccessful -> DeliveryResult.SUCCESS
                    response.code in 400..499 -> {
                        PMSSLogger.w(TAG, "Event delivery client error: HTTP ${response.code}")
                        DeliveryResult.CLIENT_ERROR
                    }
                    response.code in 500..599 -> {
                        PMSSLogger.w(TAG, "Event delivery server error: HTTP ${response.code}")
                        DeliveryResult.SERVER_ERROR
                    }
                    else -> {
                        PMSSLogger.w(TAG, "Event delivery unexpected status: HTTP ${response.code}")
                        DeliveryResult.NETWORK_ERROR
                    }
                }
            }
        } catch (e: IOException) {
            PMSSLogger.w(TAG, "Event delivery network error: ${e.message}")
            DeliveryResult.NETWORK_ERROR
        }
    }

    /**
     * Delivers an event JSON payload to the backend via HTTPS POST.
     *
     * @param eventJson The serialised event JSON string.
     * @return `true` if the server acknowledged receipt (2xx response).
     */
    private fun deliverEvent(eventJson: String): Boolean {
        return deliverEventWithStatus(eventJson) == DeliveryResult.SUCCESS
    }

    /**
     * Checks whether the device has network connectivity.
     *
     * @return `true` if the device has an active network connection.
     */
    private fun isNetworkAvailable(): Boolean {
        val connectivityManager = context.getSystemService(
            Context.CONNECTIVITY_SERVICE
        ) as? ConnectivityManager ?: return false

        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            val network = connectivityManager.activeNetwork ?: return false
            val capabilities = connectivityManager.getNetworkCapabilities(network) ?: return false
            capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        } else {
            @Suppress("DEPRECATION")
            connectivityManager.activeNetworkInfo?.isConnected == true
        }
    }

    /**
     * Releases resources held by the reporter. Should be called
     * during SDK shutdown.
     */
    fun shutdown() {
        stop()
        eventQueue.close()
        PMSSLogger.i(TAG, "EventReporter shut down")
    }

    companion object {
        private const val TAG = "EventReporter"

        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

        /** Interval between automatic queue flush attempts (30 seconds). */
        private const val FLUSH_INTERVAL_MS = 30_000L

        /** Maximum events to flush in a single batch. */
        private const val FLUSH_BATCH_SIZE = 50

        /** Maximum number of events allowed in the queue. Oldest are dropped when exceeded. */
        private const val MAX_QUEUE_SIZE = 1000

        /** Maximum event age before it is considered stale and dropped (24 hours). */
        private const val MAX_EVENT_AGE_MS = 24 * 60 * 60 * 1000L

        /** HTTP connection timeout. */
        private const val CONNECTION_TIMEOUT_SECONDS = 10L

        /** HTTP read timeout. */
        private const val READ_TIMEOUT_SECONDS = 15L

        /** HTTP write timeout. */
        private const val WRITE_TIMEOUT_SECONDS = 15L
    }
}
