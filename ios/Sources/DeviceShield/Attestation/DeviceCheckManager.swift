// PMSS - PayMedia Mobile Security Suite
// DeviceCheckManager.swift - Apple DeviceCheck integration
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import DeviceCheck
import Core

/// Manages Apple DeviceCheck operations for per-device state tracking.
///
/// DeviceCheck provides a server-to-server API that lets the backend
/// set and query two bits of data per device. This enables use cases
/// such as flagging fraudulent devices without exposing device identity.
///
/// ## Workflow
///
/// 1. **Generate Token**: Use `DCDevice` to generate a temporary device token.
/// 2. **Send to Backend**: Transmit the token to the PMSS backend.
/// 3. **Backend Verification**: The backend uses Apple's DeviceCheck API to
///    validate the token and manage per-device state.
///
/// ## Thread Safety
///
/// Implemented as an actor for serialized token generation and state management.
public actor DeviceCheckManager {

    // MARK: - Properties

    /// The DeviceCheck device instance.
    private let device: DCDevice

    /// URLSession for backend communication.
    private let session: URLSession

    /// Cached device token (tokens expire quickly, so this is short-lived).
    private var cachedToken: Data?

    /// Timestamp of the last token generation.
    private var tokenTimestamp: Date?

    /// Token validity duration (tokens are valid for a limited time).
    private static let tokenValiditySeconds: TimeInterval = 300

    // MARK: - Initialization

    /// Creates a new DeviceCheck manager.
    ///
    /// - Parameter session: URLSession for backend requests. Defaults to `.shared`.
    public init(session: URLSession = .shared) {
        self.device = DCDevice.current
        self.session = session
    }

    // MARK: - Availability

    /// Whether DeviceCheck is supported on this device.
    ///
    /// DeviceCheck requires actual Apple hardware; it is not supported
    /// on the Simulator.
    public var isSupported: Bool {
        device.isSupported
    }

    // MARK: - Token Generation

    /// Generates a DeviceCheck token for backend verification.
    ///
    /// The token is a temporary, opaque blob that the backend sends to
    /// Apple's DeviceCheck API for validation.
    ///
    /// - Returns: A ``DeviceCheckResult`` with the token on success.
    public func generateToken() async -> DeviceCheckResult {
        guard isSupported else {
            return DeviceCheckResult(
                status: .unsupported,
                token: nil,
                details: "DeviceCheck is not supported on this device"
            )
        }

        do {
            let token = try await device.generateToken()
            self.cachedToken = token
            self.tokenTimestamp = Date()

            PMSSLogger.shared.debug(
                "DeviceCheck token generated (\(token.count) bytes)",
                module: "DeviceShield"
            )

            return DeviceCheckResult(
                status: .tokenGenerated,
                token: token,
                details: "Device token generated successfully"
            )
        } catch {
            PMSSLogger.shared.error(
                "DeviceCheck token generation failed: \(error.localizedDescription)",
                module: "DeviceShield"
            )

            return DeviceCheckResult(
                status: .error,
                token: nil,
                details: "Token generation failed: \(error.localizedDescription)"
            )
        }
    }

    // MARK: - Backend Verification

    /// Sends the device token to the backend for verification and state management.
    ///
    /// The backend validates the token with Apple's DeviceCheck API and
    /// returns the per-device two-bit state along with any trust assessments.
    ///
    /// - Parameters:
    ///   - endpoint: The backend DeviceCheck verification endpoint URL.
    ///   - apiKey: The API key for authentication.
    /// - Returns: A ``DeviceCheckResult`` indicating the verification outcome.
    public func verifyWithBackend(
        endpoint: URL,
        apiKey: String
    ) async -> DeviceCheckResult {
        // Generate a fresh token if needed
        let token: Data
        if let cached = cachedToken,
           let timestamp = tokenTimestamp,
           Date().timeIntervalSince(timestamp) < Self.tokenValiditySeconds {
            token = cached
        } else {
            let tokenResult = await generateToken()
            guard let generatedToken = tokenResult.token else {
                return tokenResult
            }
            token = generatedToken
        }

        let payload: [String: Any] = [
            "deviceToken": token.base64EncodedString(),
            "timestamp": ISO8601DateFormatter().string(from: Date())
        ]

        guard let body = try? JSONSerialization.data(withJSONObject: payload) else {
            return DeviceCheckResult(
                status: .error,
                token: token,
                details: "Failed to serialize device token payload"
            )
        }

        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer \(apiKey)", forHTTPHeaderField: "Authorization")
        request.httpBody = body

        do {
            let (responseData, response) = try await session.data(for: request)

            guard let httpResponse = response as? HTTPURLResponse else {
                return DeviceCheckResult(
                    status: .error,
                    token: token,
                    details: "Invalid response from backend"
                )
            }

            if (200...299).contains(httpResponse.statusCode) {
                // Parse the two-bit state from the response
                let deviceState = parseDeviceState(from: responseData)

                PMSSLogger.shared.info(
                    "DeviceCheck token verified by backend (state: bit0=\(deviceState.bit0), bit1=\(deviceState.bit1))",
                    module: "DeviceShield"
                )

                return DeviceCheckResult(
                    status: .verified,
                    token: token,
                    deviceState: deviceState,
                    details: "Device token verified by backend"
                )
            } else {
                return DeviceCheckResult(
                    status: .verificationFailed,
                    token: token,
                    details: "Backend verification failed with status \(httpResponse.statusCode)"
                )
            }
        } catch {
            return DeviceCheckResult(
                status: .error,
                token: token,
                details: "Backend verification request failed: \(error.localizedDescription)"
            )
        }
    }

    // MARK: - State Management

    /// Requests the backend to update the per-device two-bit state.
    ///
    /// - Parameters:
    ///   - bit0: The value for the first bit.
    ///   - bit1: The value for the second bit.
    ///   - endpoint: The backend state update endpoint URL.
    ///   - apiKey: The API key for authentication.
    /// - Returns: A ``DeviceCheckResult`` indicating the update outcome.
    public func updateDeviceState(
        bit0: Bool,
        bit1: Bool,
        endpoint: URL,
        apiKey: String
    ) async -> DeviceCheckResult {
        // Generate a fresh token
        let tokenResult = await generateToken()
        guard let token = tokenResult.token else {
            return tokenResult
        }

        let payload: [String: Any] = [
            "deviceToken": token.base64EncodedString(),
            "bit0": bit0,
            "bit1": bit1,
            "timestamp": ISO8601DateFormatter().string(from: Date())
        ]

        guard let body = try? JSONSerialization.data(withJSONObject: payload) else {
            return DeviceCheckResult(
                status: .error,
                token: token,
                details: "Failed to serialize state update payload"
            )
        }

        var request = URLRequest(url: endpoint)
        request.httpMethod = "PUT"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer \(apiKey)", forHTTPHeaderField: "Authorization")
        request.httpBody = body

        do {
            let (_, response) = try await session.data(for: request)

            guard let httpResponse = response as? HTTPURLResponse else {
                return DeviceCheckResult(
                    status: .error,
                    token: token,
                    details: "Invalid response from backend"
                )
            }

            if (200...299).contains(httpResponse.statusCode) {
                PMSSLogger.shared.info(
                    "DeviceCheck state updated (bit0=\(bit0), bit1=\(bit1))",
                    module: "DeviceShield"
                )

                return DeviceCheckResult(
                    status: .stateUpdated,
                    token: token,
                    deviceState: DeviceState(bit0: bit0, bit1: bit1),
                    details: "Device state updated successfully"
                )
            } else {
                return DeviceCheckResult(
                    status: .error,
                    token: token,
                    details: "State update failed with status \(httpResponse.statusCode)"
                )
            }
        } catch {
            return DeviceCheckResult(
                status: .error,
                token: token,
                details: "State update request failed: \(error.localizedDescription)"
            )
        }
    }

    // MARK: - Private

    /// Parses the device state from the backend response.
    private func parseDeviceState(from data: Data) -> DeviceState {
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return DeviceState(bit0: false, bit1: false)
        }

        let bit0 = json["bit0"] as? Bool ?? false
        let bit1 = json["bit1"] as? Bool ?? false

        return DeviceState(bit0: bit0, bit1: bit1)
    }
}

// MARK: - Device Check Result

/// The result of a DeviceCheck operation.
public struct DeviceCheckResult: Sendable {

    /// The status of the DeviceCheck operation.
    public let status: DeviceCheckStatus

    /// The device token, if generated.
    public let token: Data?

    /// The per-device two-bit state, if retrieved.
    public let deviceState: DeviceState?

    /// Human-readable description of the result.
    public let details: String

    /// Creates a DeviceCheck result.
    public init(
        status: DeviceCheckStatus,
        token: Data?,
        deviceState: DeviceState? = nil,
        details: String
    ) {
        self.status = status
        self.token = token
        self.deviceState = deviceState
        self.details = details
    }
}

// MARK: - Device Check Status

/// The status of a DeviceCheck operation.
public enum DeviceCheckStatus: String, Sendable {
    /// DeviceCheck is not supported on this device.
    case unsupported

    /// Device token was successfully generated.
    case tokenGenerated

    /// Backend verification succeeded.
    case verified

    /// Backend verification failed.
    case verificationFailed

    /// Per-device state was successfully updated.
    case stateUpdated

    /// An error occurred during the operation.
    case error
}

// MARK: - Device State

/// The per-device two-bit state managed by Apple's DeviceCheck API.
///
/// These bits are opaque to Apple and can be used by the backend for
/// any purpose, such as flagging fraudulent devices.
public struct DeviceState: Sendable, Equatable {
    /// The first bit of the device state.
    public let bit0: Bool

    /// The second bit of the device state.
    public let bit1: Bool

    /// Creates a device state.
    public init(bit0: Bool, bit1: Bool) {
        self.bit0 = bit0
        self.bit1 = bit1
    }
}
