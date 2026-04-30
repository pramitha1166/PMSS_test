// PMSS - PayMedia Mobile Security Suite
// EventReporter.swift - Threat event telemetry reporter
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import CryptoKit

/// Reports threat events to the PMSS Telemetry Service with at-least-once delivery.
///
/// `EventReporter` manages the full event lifecycle:
/// 1. Signs each event with HMAC-SHA256 using a device-bound key.
/// 2. Attempts immediate delivery via `URLSession` POST.
/// 3. On failure, enqueues the event in the encrypted ``EventQueue``.
/// 4. Periodically drains the offline queue when connectivity is restored.
///
/// ## At-Least-Once Delivery
///
/// Events are not removed from the queue until the backend acknowledges receipt.
/// This guarantees that no event is lost due to network failures, though events
/// may be delivered more than once. The backend uses `eventId` for deduplication.
///
/// ## Thread Safety
///
/// Implemented as an actor for serialized access to internal state.
public actor EventReporter {

    // MARK: - Singleton

    /// Shared event reporter instance.
    public static let shared = EventReporter()

    // MARK: - Constants

    /// Keychain tag for the HMAC signing key.
    private static let hmacKeyTag = "com.paymedia.pmss.event.hmac.key"

    /// Maximum events to send in a single batch.
    private static let batchSize = 50

    /// Retry interval for offline queue drain (seconds).
    private static let drainIntervalSeconds: TimeInterval = 60

    // MARK: - Properties

    /// The URL session for network requests.
    /// Uses the pinned session if set, otherwise a default session.
    private var session: URLSession

    /// The event queue for offline storage.
    private let eventQueue: EventQueue

    /// The reporting endpoint URL.
    private var reportingEndpoint: URL?

    /// The API key for authentication.
    private var apiKey: String?

    /// Timer for periodic queue drain.
    private var drainTask: Task<Void, Never>?

    /// Whether the reporter has been started.
    private var isRunning = false

    // MARK: - Initialization

    private init() {
        let config = URLSessionConfiguration.default
        config.timeoutIntervalForRequest = 30
        config.timeoutIntervalForResource = 60
        config.waitsForConnectivity = true
        self.session = URLSession(configuration: config)
        self.eventQueue = EventQueue.shared
    }

    /// Initializer for testing with injected dependencies.
    init(session: URLSession, eventQueue: EventQueue) {
        self.session = session
        self.eventQueue = eventQueue
    }

    // MARK: - Secure Session

    /// Replaces the default URLSession with a certificate-pinned session.
    ///
    /// Called by CryptoShield when it registers with the SDK. After this call,
    /// all event reporting uses the pinned session for MITM protection.
    ///
    /// - Parameter pinnedSession: A URLSession with certificate pinning enabled.
    public func setSecureSession(_ pinnedSession: URLSession) {
        self.session = pinnedSession
        PMSSLogger.shared.info(
            "EventReporter: upgraded to pinned URLSession",
            module: "EventReporter"
        )
    }

    // MARK: - Lifecycle

    /// Configures and starts the event reporter.
    ///
    /// - Parameters:
    ///   - endpoint: The telemetry service URL.
    ///   - apiKey: The API key for authentication.
    public func start(endpoint: URL?, apiKey: String) {
        self.reportingEndpoint = endpoint
        self.apiKey = apiKey
        self.isRunning = true

        ensureHmacKey()
        startDrainLoop()

        PMSSLogger.shared.info("EventReporter started", module: "EventReporter")
    }

    /// Stops the event reporter and cancels the drain loop.
    public func stop() {
        drainTask?.cancel()
        drainTask = nil
        isRunning = false
        PMSSLogger.shared.info("EventReporter stopped", module: "EventReporter")
    }

    // MARK: - Reporting

    /// Reports a threat event to the telemetry backend.
    ///
    /// The event is signed with HMAC-SHA256 before transmission. If the
    /// network request fails, the event is enqueued for later delivery.
    ///
    /// - Parameter event: The threat event to report.
    public func report(_ event: ThreatEvent) async {
        var signedEvent = event
        signedEvent.hmacSha256 = signEvent(event)

        guard let endpoint = reportingEndpoint else {
            PMSSLogger.shared.debug(
                "No reporting endpoint configured, queueing event",
                module: "EventReporter"
            )
            enqueueEvent(signedEvent)
            return
        }

        do {
            try await sendEvent(signedEvent, to: endpoint)
            PMSSLogger.shared.debug(
                "Event reported: \(event.id)",
                module: "EventReporter"
            )
        } catch {
            PMSSLogger.shared.warning(
                "Failed to report event, queueing: \(error.localizedDescription)",
                module: "EventReporter"
            )
            enqueueEvent(signedEvent)
        }
    }

    // MARK: - Queue Drain

    /// Attempts to drain the offline event queue.
    ///
    /// Retrieves events from the queue, sends them in batches, and removes
    /// successfully delivered events.
    public func drainQueue() async {
        guard let endpoint = reportingEndpoint else { return }

        do {
            let events = try await eventQueue.peek(count: Self.batchSize)
            guard !events.isEmpty else { return }

            PMSSLogger.shared.debug(
                "Draining \(events.count) events from queue",
                module: "EventReporter"
            )

            var deliveredIds: Set<UUID> = []

            for event in events {
                do {
                    try await sendEvent(event, to: endpoint)
                    deliveredIds.insert(event.id)
                } catch {
                    PMSSLogger.shared.debug(
                        "Queue drain: failed to send event \(event.id): \(error)",
                        module: "EventReporter"
                    )
                    break // Stop on first failure, retry later
                }
            }

            if !deliveredIds.isEmpty {
                try await eventQueue.removeEvents(ids: deliveredIds)
                PMSSLogger.shared.info(
                    "Drained \(deliveredIds.count) events from queue",
                    module: "EventReporter"
                )
            }
        } catch {
            PMSSLogger.shared.warning(
                "Queue drain failed: \(error.localizedDescription)",
                module: "EventReporter"
            )
        }
    }

    // MARK: - Private Helpers

    /// Sends a single event via HTTP POST.
    private func sendEvent(_ event: ThreatEvent, to endpoint: URL) async throws {
        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")

        if let apiKey = apiKey {
            request.setValue("Bearer \(apiKey)", forHTTPHeaderField: "Authorization")
        }

        request.httpBody = try event.toJSONData()

        let (_, response) = try await session.data(for: request)

        guard let httpResponse = response as? HTTPURLResponse else {
            throw ReporterError.invalidResponse
        }

        guard (200...299).contains(httpResponse.statusCode) else {
            throw ReporterError.serverError(statusCode: httpResponse.statusCode)
        }
    }

    /// Enqueues an event for offline delivery.
    private func enqueueEvent(_ event: ThreatEvent) {
        Task {
            do {
                try await eventQueue.enqueue(event)
            } catch {
                PMSSLogger.shared.error(
                    "Failed to enqueue event: \(error.localizedDescription)",
                    module: "EventReporter"
                )
            }
        }
    }

    /// Signs an event with HMAC-SHA256.
    private func signEvent(_ event: ThreatEvent) -> String? {
        do {
            let jsonData = try event.toJSONData()
            return try hmacSign(data: jsonData)
        } catch {
            PMSSLogger.shared.warning(
                "Failed to sign event: \(error.localizedDescription)",
                module: "EventReporter"
            )
            return nil
        }
    }

    /// Computes HMAC-SHA256 using the stored signing key.
    private func hmacSign(data: Data) throws -> String {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.paymedia.pmss.keystore",
            kSecAttrAccount as String: Self.hmacKeyTag,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        guard status == errSecSuccess, let keyData = result as? Data else {
            throw SecureKeyStore.KeyStoreError.keyNotFound(tag: Self.hmacKeyTag)
        }

        let key = SymmetricKey(data: keyData)
        return HmacUtil.sign(data: data, key: key)
    }

    /// Ensures the HMAC signing key exists in the Keychain.
    private func ensureHmacKey() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.paymedia.pmss.keystore",
            kSecAttrAccount as String: Self.hmacKeyTag,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        if status == errSecItemNotFound {
            var keyBytes = [UInt8](repeating: 0, count: 32)
            guard SecRandomCopyBytes(kSecRandomDefault, keyBytes.count, &keyBytes) == errSecSuccess else {
                PMSSLogger.shared.error("Failed to generate HMAC key", module: "EventReporter")
                return
            }

            let addQuery: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: "com.paymedia.pmss.keystore",
                kSecAttrAccount as String: Self.hmacKeyTag,
                kSecValueData as String: Data(keyBytes),
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            ]

            SecItemAdd(addQuery as CFDictionary, nil)
            PMSSLogger.shared.debug("Generated HMAC signing key", module: "EventReporter")
        }
    }

    /// Starts the periodic queue drain loop.
    private func startDrainLoop() {
        drainTask?.cancel()
        drainTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: UInt64(Self.drainIntervalSeconds * 1_000_000_000))

                guard !Task.isCancelled else { break }
                await self?.drainQueue()
            }
        }
    }

    // MARK: - Errors

    /// Errors specific to event reporting.
    enum ReporterError: Error, Sendable {
        case invalidResponse
        case serverError(statusCode: Int)
        case encodingError(String)
    }
}
