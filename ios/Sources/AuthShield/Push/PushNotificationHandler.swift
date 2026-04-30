// PMSS - PayMedia Mobile Security Suite
// PushNotificationHandler.swift - APNs push notification integration
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import UserNotifications
import Core

/// Handles PMSS push authentication notifications from APNs.
///
/// `PushNotificationHandler` parses incoming push notifications, extracts
/// PMSS authentication challenge payloads, and routes them to the
/// ``PushAuthenticator`` for processing.
///
/// ## Integration
///
/// Register the handler as a `UNUserNotificationCenterDelegate` or call
/// ``handleNotification(userInfo:)`` directly from your app delegate.
///
/// ```swift
/// // In AppDelegate
/// func application(
///     _ application: UIApplication,
///     didReceiveRemoteNotification userInfo: [AnyHashable: Any]
/// ) async -> UIBackgroundFetchResult {
///     let handled = await PushNotificationHandler.shared
///         .handleNotification(userInfo: userInfo)
///     return handled ? .newData : .noData
/// }
/// ```
///
/// ## Push Payload Format
///
/// PMSS authentication push notifications use the following payload structure:
/// ```json
/// {
///     "aps": { "content-available": 1 },
///     "pmss": {
///         "type": "auth_challenge",
///         "challenge_id": "abc-123",
///         "challenge_data": "<base64>",
///         "rp_id": "example.com",
///         "transaction_summary": "Pay ACME Corp 150.00 EUR",
///         "expires_at": "2025-06-15T08:32:00.000Z"
///     }
/// }
/// ```
public final class PushNotificationHandler: NSObject, @unchecked Sendable {

    // MARK: - Singleton

    /// Shared push notification handler instance.
    public static let shared = PushNotificationHandler()

    // MARK: - Constants

    /// The key in the push payload that contains PMSS data.
    private static let pmssPayloadKey = "pmss"

    /// The push type indicating an authentication challenge.
    private static let authChallengeType = "auth_challenge"

    /// Logger module name.
    private static let logModule = "AuthShield.Push"

    // MARK: - Properties

    /// The push authenticator for challenge routing.
    private let pushAuthenticator: PushAuthenticator

    /// The AuthShield configuration.
    private let config: AuthShieldConfig

    /// Lock for thread-safe access.
    private let lock = NSLock()

    /// Callback invoked when a push challenge is received.
    /// The integrator can use this to present approval UI.
    private var _onChallengeReceived: ((PushAuthenticator.PushChallenge) -> Void)?

    /// Thread-safe access to the challenge received callback.
    public var onChallengeReceived: ((PushAuthenticator.PushChallenge) -> Void)? {
        get { lock.withLock { _onChallengeReceived } }
        set { lock.withLock { _onChallengeReceived = newValue } }
    }

    // MARK: - Initialization

    private override init() {
        self.config = .default
        self.pushAuthenticator = PushAuthenticator(config: .default)
        super.init()
    }

    /// Creates a push notification handler with custom dependencies.
    ///
    /// - Parameters:
    ///   - config: The AuthShield configuration.
    ///   - pushAuthenticator: The push authenticator for challenge routing.
    init(config: AuthShieldConfig, pushAuthenticator: PushAuthenticator) {
        self.config = config
        self.pushAuthenticator = pushAuthenticator
        super.init()
    }

    // MARK: - Notification Handling

    /// Processes a remote notification payload for PMSS authentication challenges.
    ///
    /// Parses the notification's `userInfo` dictionary, extracts the PMSS
    /// challenge payload if present, and enqueues it with the push authenticator.
    ///
    /// - Parameter userInfo: The notification payload dictionary.
    /// - Returns: `true` if the notification contained a PMSS challenge and was
    ///   handled, `false` if it was not a PMSS notification.
    public func handleNotification(userInfo: [AnyHashable: Any]) async -> Bool {
        guard let pmssPayload = userInfo[Self.pmssPayloadKey] as? [String: Any] else {
            return false
        }

        guard let type = pmssPayload["type"] as? String,
              type == Self.authChallengeType else {
            PMSSLogger.shared.debug(
                "Non-auth PMSS push notification received, type: \(pmssPayload["type"] ?? "unknown")",
                module: Self.logModule
            )
            return false
        }

        guard let challengeId = pmssPayload["challenge_id"] as? String,
              let challengeDataBase64 = pmssPayload["challenge_data"] as? String,
              let challengeData = Data(base64Encoded: challengeDataBase64) else {
            PMSSLogger.shared.error(
                "Invalid PMSS push challenge payload: missing required fields",
                module: Self.logModule
            )
            return false
        }

        let relyingPartyId = pmssPayload["rp_id"] as? String ?? config.relyingPartyId
        let transactionSummary = pmssPayload["transaction_summary"] as? String

        let expiresAt: Date
        if let expiresAtString = pmssPayload["expires_at"] as? String {
            let formatter = ISO8601DateFormatter()
            formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            expiresAt = formatter.date(from: expiresAtString) ?? Date(timeIntervalSinceNow: config.pushChallengeExpiry)
        } else {
            expiresAt = Date(timeIntervalSinceNow: config.pushChallengeExpiry)
        }

        let challenge = PushAuthenticator.PushChallenge(
            challengeId: challengeId,
            challengeData: challengeData,
            transactionSummary: transactionSummary,
            receivedAt: Date(),
            expiresAt: expiresAt,
            relyingPartyId: relyingPartyId
        )

        await pushAuthenticator.enqueueChallenge(challenge)

        PMSSLogger.shared.info(
            "Push challenge received: \(challengeId)",
            module: Self.logModule
        )

        // Notify integrator
        onChallengeReceived?(challenge)

        return true
    }

    /// Checks whether a notification payload contains a PMSS authentication challenge.
    ///
    /// This is a lightweight check that does not enqueue or process the challenge.
    ///
    /// - Parameter userInfo: The notification payload dictionary.
    /// - Returns: `true` if the payload contains a PMSS authentication challenge.
    public func isPMSSNotification(userInfo: [AnyHashable: Any]) -> Bool {
        guard let pmssPayload = userInfo[Self.pmssPayloadKey] as? [String: Any],
              let type = pmssPayload["type"] as? String else {
            return false
        }
        return type == Self.authChallengeType
    }
}

// MARK: - UNUserNotificationCenterDelegate

extension PushNotificationHandler: UNUserNotificationCenterDelegate {

    /// Handles notification presentation when the app is in the foreground.
    ///
    /// PMSS authentication challenges are displayed as banners with sound
    /// to prompt the user for action.
    public func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        let userInfo = notification.request.content.userInfo

        if isPMSSNotification(userInfo: userInfo) {
            Task {
                await handleNotification(userInfo: userInfo)
            }
            completionHandler([.banner, .sound])
        } else {
            completionHandler([])
        }
    }

    /// Handles notification response when the user interacts with a notification.
    public func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let userInfo = response.notification.request.content.userInfo

        if isPMSSNotification(userInfo: userInfo) {
            Task {
                await handleNotification(userInfo: userInfo)
                completionHandler()
            }
        } else {
            completionHandler()
        }
    }
}
