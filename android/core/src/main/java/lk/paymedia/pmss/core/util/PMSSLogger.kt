/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.util

import android.util.Log

/**
 * Internal SDK logger with configurable log levels.
 *
 * In production mode, sensitive data is never logged. In debug mode,
 * verbose logging is available for SDK integration and troubleshooting.
 *
 * Usage:
 * ```kotlin
 * PMSSLogger.d("MyTag", "Debug message")
 * PMSSLogger.e("MyTag", "Error occurred", throwable)
 * ```
 *
 * @see [setLogLevel] to configure the minimum log level.
 * @see [setDebugMode] to toggle debug/production behaviour.
 */
object PMSSLogger {

    private const val SDK_TAG_PREFIX = "PMSS"

    /**
     * Minimum log level that will be written. Messages below this
     * threshold are silently discarded.
     */
    @Volatile
    var logLevel: LogLevel = LogLevel.WARN
        private set

    /**
     * When `false` (production), `VERBOSE` and `DEBUG` messages are
     * suppressed regardless of [logLevel], and any message content
     * is sanitised to strip potentially sensitive values.
     */
    @Volatile
    var isDebugMode: Boolean = false
        private set

    /**
     * Supported log levels in increasing order of severity.
     */
    enum class LogLevel(val priority: Int) {
        VERBOSE(Log.VERBOSE),
        DEBUG(Log.DEBUG),
        INFO(Log.INFO),
        WARN(Log.WARN),
        ERROR(Log.ERROR),
        NONE(Int.MAX_VALUE)
    }

    /**
     * Sets the minimum log level. Messages with a priority below
     * this level are discarded.
     *
     * @param level The minimum [LogLevel] to emit.
     */
    fun setLogLevel(level: LogLevel) {
        logLevel = level
    }

    /**
     * Enables or disables debug mode.
     *
     * In debug mode, verbose and debug messages are permitted and
     * log content is not sanitised. **Never enable debug mode in
     * production builds.**
     *
     * @param enabled `true` to enable debug logging.
     */
    fun setDebugMode(enabled: Boolean) {
        isDebugMode = enabled
        if (enabled) {
            logLevel = LogLevel.VERBOSE
        }
    }

    /** Logs a verbose message. Only emitted in debug mode. */
    fun v(tag: String, message: String) {
        if (!isDebugMode) return
        log(LogLevel.VERBOSE, tag, message)
    }

    /** Logs a debug message. Only emitted in debug mode. */
    fun d(tag: String, message: String) {
        if (!isDebugMode) return
        log(LogLevel.DEBUG, tag, message)
    }

    /** Logs an informational message. */
    fun i(tag: String, message: String) {
        log(LogLevel.INFO, tag, message)
    }

    /** Logs a warning message. */
    fun w(tag: String, message: String, throwable: Throwable? = null) {
        log(LogLevel.WARN, tag, message, throwable)
    }

    /** Logs an error message. */
    fun e(tag: String, message: String, throwable: Throwable? = null) {
        log(LogLevel.ERROR, tag, message, throwable)
    }

    /**
     * Core logging method. Applies level filtering, production
     * sanitisation, and delegates to [android.util.Log].
     */
    private fun log(
        level: LogLevel,
        tag: String,
        message: String,
        throwable: Throwable? = null
    ) {
        if (level.priority < logLevel.priority) return

        val fullTag = "$SDK_TAG_PREFIX:$tag"
        val sanitisedMessage = if (isDebugMode) message else sanitise(message)

        when (level) {
            LogLevel.VERBOSE -> Log.v(fullTag, sanitisedMessage)
            LogLevel.DEBUG -> Log.d(fullTag, sanitisedMessage)
            LogLevel.INFO -> Log.i(fullTag, sanitisedMessage)
            LogLevel.WARN -> {
                if (throwable != null) Log.w(fullTag, sanitisedMessage, throwable)
                else Log.w(fullTag, sanitisedMessage)
            }
            LogLevel.ERROR -> {
                if (throwable != null) Log.e(fullTag, sanitisedMessage, throwable)
                else Log.e(fullTag, sanitisedMessage)
            }
            LogLevel.NONE -> { /* no-op */ }
        }
    }

    /**
     * Sanitises log messages for production builds by redacting
     * values that look like keys, tokens, or other secrets.
     */
    private fun sanitise(message: String): String {
        return message
            .replace(Regex("(key|token|secret|password|apiKey|api_key)=[^&\\s]+", RegexOption.IGNORE_CASE), "$1=[REDACTED]")
            .replace(Regex("[A-Za-z0-9+/]{40,}={0,2}"), "[REDACTED_BASE64]")
    }
}
