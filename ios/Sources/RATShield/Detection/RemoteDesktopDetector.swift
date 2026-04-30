// PMSS - PayMedia Mobile Security Suite
// RemoteDesktopDetector.swift - Remote access and screen sharing detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core

#if canImport(UIKit)
import UIKit
#endif

/// Detects active remote desktop sessions and screen sharing on iOS.
///
/// Detection vectors include:
/// - **Screen mirroring**: Checks `UIScreen.screens` for additional displays
///   indicating AirPlay mirroring or wired output.
/// - **Screen capture notification**: Monitors `UIScreen.isCaptured` for active
///   recording/mirroring sessions initiated externally.
/// - **URL scheme probing**: Checks for registered URL schemes of known remote
///   access applications (TeamViewer, AnyDesk, etc.).
/// - **App detection**: Checks if known remote access applications are installed
///   by probing URL schemes and bundle identifiers.
///
/// ## Thread Safety
///
/// Implemented as an actor for serialized access to detection state.
/// UI-related checks are dispatched to the main actor as required.
public actor RemoteDesktopDetector {

    // MARK: - Types

    /// A detected remote access indicator.
    public struct RemoteAccessIndicator: Sendable, Equatable {
        /// The type of indicator detected.
        public let indicatorType: IndicatorType

        /// Human-readable description of the detection.
        public let description: String

        /// The associated application, if identified.
        public let applicationName: String?

        /// The URL scheme or bundle ID associated with this indicator.
        public let identifier: String?

        public init(
            indicatorType: IndicatorType,
            description: String,
            applicationName: String? = nil,
            identifier: String? = nil
        ) {
            self.indicatorType = indicatorType
            self.description = description
            self.applicationName = applicationName
            self.identifier = identifier
        }
    }

    /// The type of remote access indicator.
    public enum IndicatorType: String, Sendable, Equatable {
        /// An external display is connected (AirPlay, wired).
        case externalDisplay
        /// The screen is being captured or mirrored.
        case screenCaptured
        /// A known remote access app URL scheme is registered.
        case remoteAccessURLScheme
        /// A known remote access app is detected via installed apps.
        case remoteAccessAppInstalled
        /// ReplayKit recording detected from external source.
        case replayKitExternal
    }

    /// Result of a remote desktop detection scan.
    public struct RemoteDesktopDetectionResult: Sendable {
        /// Whether any remote access indicators were found.
        public let isRemoteAccessActive: Bool

        /// All detected indicators.
        public let indicators: [RemoteAccessIndicator]

        /// The highest severity among all detections.
        public let maxSeverity: Severity

        /// Whether screen mirroring is currently active.
        public let isScreenMirrored: Bool

        /// Whether screen capture is currently active.
        public let isScreenCaptured: Bool

        /// Number of connected screens.
        public let connectedScreenCount: Int

        /// Timestamp of this scan.
        public let timestamp: Date

        /// Threat classes triggered by this scan.
        public let threatClasses: [ThreatClass]

        public init(
            isRemoteAccessActive: Bool = false,
            indicators: [RemoteAccessIndicator] = [],
            maxSeverity: Severity = .info,
            isScreenMirrored: Bool = false,
            isScreenCaptured: Bool = false,
            connectedScreenCount: Int = 1,
            timestamp: Date = Date(),
            threatClasses: [ThreatClass] = []
        ) {
            self.isRemoteAccessActive = isRemoteAccessActive
            self.indicators = indicators
            self.maxSeverity = maxSeverity
            self.isScreenMirrored = isScreenMirrored
            self.isScreenCaptured = isScreenCaptured
            self.connectedScreenCount = connectedScreenCount
            self.timestamp = timestamp
            self.threatClasses = threatClasses
        }

        /// A clean result indicating no remote access.
        public static let clean = RemoteDesktopDetectionResult()
    }

    // MARK: - Properties

    /// The RAT signature database for app identification.
    private let signatureDb: RATSignatureDatabase

    /// Whether the detector is actively running.
    private(set) var isRunning: Bool = false

    /// Known remote access URL schemes to probe.
    private static let remoteAccessSchemes: [(scheme: String, appName: String)] = [
        ("teamviewer://", "TeamViewer"),
        ("tvsupport://", "TeamViewer QuickSupport"),
        ("anydesk://", "AnyDesk"),
        ("vnc://", "VNC"),
        ("splashtop://", "Splashtop"),
        ("logmein://", "LogMeIn"),
        ("bomgar://", "BeyondTrust"),
        ("connectwise://", "ConnectWise"),
        ("gotomeeting://", "GoToMeeting"),
        ("chrome-remote-desktop://", "Chrome Remote Desktop"),
        ("zoommtg://", "Zoom")
    ]

    /// Cache of screen capture observer.
    private var screenCaptureObserver: NSObjectProtocol?

    /// Last known screen capture state.
    private var lastScreenCaptured: Bool = false

    // MARK: - Initialization

    /// Creates a remote desktop detector with the specified signature database.
    ///
    /// - Parameter signatureDb: The signature database for app identification.
    public init(signatureDb: RATSignatureDatabase) {
        self.signatureDb = signatureDb
    }

    // MARK: - Lifecycle

    /// Starts the remote desktop detector.
    ///
    /// Registers for screen capture notifications and performs an initial scan.
    public func start() {
        guard !isRunning else { return }
        isRunning = true

        // Register for screen capture notifications
        registerScreenCaptureObserver()

        PMSSLogger.shared.info("RemoteDesktopDetector started", module: "RATShield")
    }

    /// Stops the remote desktop detector.
    public func stop() {
        isRunning = false
        removeScreenCaptureObserver()

        PMSSLogger.shared.info("RemoteDesktopDetector stopped", module: "RATShield")
    }

    // MARK: - Scanning

    /// Performs a full remote desktop detection scan.
    ///
    /// Checks for external displays, screen capture, and known remote access
    /// applications.
    ///
    /// - Returns: A ``RemoteDesktopDetectionResult`` summarizing all findings.
    public func scan() async -> RemoteDesktopDetectionResult {
        var indicators: [RemoteAccessIndicator] = []
        var threatClasses: Set<ThreatClass> = []

        // Check for screen mirroring and capture (requires main thread)
        let screenInfo = await checkScreenState()

        if screenInfo.isScreenMirrored {
            indicators.append(RemoteAccessIndicator(
                indicatorType: .externalDisplay,
                description: "External display connected (\(screenInfo.screenCount) screens)",
                applicationName: nil,
                identifier: nil
            ))
            threatClasses.insert(.remoteDesktopActive)
        }

        if screenInfo.isScreenCaptured {
            indicators.append(RemoteAccessIndicator(
                indicatorType: .screenCaptured,
                description: "Screen is being captured or recorded",
                applicationName: nil,
                identifier: nil
            ))
            threatClasses.insert(.screenRecording)
        }

        // Check for remote access URL schemes
        let schemeIndicators = await checkRemoteAccessSchemes()
        indicators.append(contentsOf: schemeIndicators)
        if !schemeIndicators.isEmpty {
            threatClasses.insert(.remoteDesktopActive)
        }

        // Check for known RAT app bundle IDs
        let appIndicators = await checkKnownRATApps()
        indicators.append(contentsOf: appIndicators)
        if !appIndicators.isEmpty {
            threatClasses.insert(.knownRatInstalled)
        }

        // Determine max severity
        let maxSeverity = determineMaxSeverity(indicators: indicators)

        return RemoteDesktopDetectionResult(
            isRemoteAccessActive: !indicators.isEmpty,
            indicators: indicators,
            maxSeverity: maxSeverity,
            isScreenMirrored: screenInfo.isScreenMirrored,
            isScreenCaptured: screenInfo.isScreenCaptured,
            connectedScreenCount: screenInfo.screenCount,
            timestamp: Date(),
            threatClasses: Array(threatClasses)
        )
    }

    // MARK: - Private Detection Methods

    /// Screen state information.
    struct ScreenState: Sendable {
        let isScreenMirrored: Bool
        let isScreenCaptured: Bool
        let screenCount: Int
    }

    /// Checks the current screen state for mirroring and capture.
    private func checkScreenState() async -> ScreenState {
        #if canImport(UIKit) && !os(watchOS)
        return await MainActor.run {
            let screens = UIScreen.screens
            let screenCount = screens.count
            let isScreenMirrored = screenCount > 1
            let isScreenCaptured = UIScreen.main.isCaptured

            return ScreenState(
                isScreenMirrored: isScreenMirrored,
                isScreenCaptured: isScreenCaptured,
                screenCount: screenCount
            )
        }
        #else
        return ScreenState(
            isScreenMirrored: false,
            isScreenCaptured: false,
            screenCount: 1
        )
        #endif
    }

    /// Checks for registered remote access URL schemes.
    private func checkRemoteAccessSchemes() async -> [RemoteAccessIndicator] {
        var indicators: [RemoteAccessIndicator] = []

        #if canImport(UIKit) && !os(watchOS)
        for (scheme, appName) in Self.remoteAccessSchemes {
            guard let url = URL(string: scheme) else { continue }

            let canOpen = await MainActor.run {
                UIApplication.shared.canOpenURL(url)
            }

            if canOpen {
                indicators.append(RemoteAccessIndicator(
                    indicatorType: .remoteAccessURLScheme,
                    description: "Remote access app detected: \(appName)",
                    applicationName: appName,
                    identifier: scheme
                ))

                PMSSLogger.shared.info(
                    "Remote access URL scheme detected: \(scheme) (\(appName))",
                    module: "RATShield"
                )
            }
        }
        #endif

        return indicators
    }

    /// Checks for known RAT applications by URL scheme probing.
    private func checkKnownRATApps() async -> [RemoteAccessIndicator] {
        var indicators: [RemoteAccessIndicator] = []

        let bundleIds = await signatureDb.knownRATBundleIds()

        // On iOS, we cannot directly check installed apps by bundle ID.
        // We rely on URL scheme probing (handled by checkRemoteAccessSchemes)
        // and the signature database for known schemes.
        for sig in await signatureDb.allSignatures() {
            for scheme in sig.urlSchemes {
                guard let url = URL(string: scheme) else { continue }

                #if canImport(UIKit) && !os(watchOS)
                let canOpen = await MainActor.run {
                    UIApplication.shared.canOpenURL(url)
                }

                if canOpen {
                    // Deduplicate with scheme-based detections
                    let alreadyDetected = indicators.contains {
                        $0.identifier == scheme
                    }
                    if !alreadyDetected {
                        indicators.append(RemoteAccessIndicator(
                            indicatorType: .remoteAccessAppInstalled,
                            description: "Known RAT app detected: \(sig.familyName)",
                            applicationName: sig.familyName,
                            identifier: scheme
                        ))
                    }
                }
                #endif
            }
        }

        // Suppress unused variable warning in non-UIKit contexts
        _ = bundleIds

        return indicators
    }

    /// Registers for screen capture state change notifications.
    private func registerScreenCaptureObserver() {
        #if canImport(UIKit) && !os(watchOS)
        Task { @MainActor in
            NotificationCenter.default.addObserver(
                forName: UIScreen.capturedDidChangeNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                guard let self = self else { return }
                Task {
                    await self.handleScreenCaptureChange()
                }
            }
        }
        #endif
    }

    /// Removes the screen capture observer.
    private func removeScreenCaptureObserver() {
        #if canImport(UIKit) && !os(watchOS)
        if let observer = screenCaptureObserver {
            NotificationCenter.default.removeObserver(observer)
            screenCaptureObserver = nil
        }
        #endif
    }

    /// Called when screen capture state changes.
    private func handleScreenCaptureChange() {
        #if canImport(UIKit) && !os(watchOS)
        Task { @MainActor [weak self] in
            guard let self = self else { return }
            let captured = UIScreen.main.isCaptured
            await self.updateCaptureState(captured)
        }
        #endif
    }

    /// Updates the cached capture state.
    private func updateCaptureState(_ captured: Bool) {
        if captured != lastScreenCaptured {
            lastScreenCaptured = captured
            PMSSLogger.shared.info(
                "Screen capture state changed: \(captured ? "active" : "inactive")",
                module: "RATShield"
            )
        }
    }

    /// Determines the maximum severity from all detected indicators.
    private func determineMaxSeverity(indicators: [RemoteAccessIndicator]) -> Severity {
        if indicators.isEmpty { return .info }

        var maxSeverity: Severity = .low

        for indicator in indicators {
            switch indicator.indicatorType {
            case .screenCaptured:
                if .medium > maxSeverity { maxSeverity = .medium }
            case .externalDisplay:
                if .medium > maxSeverity { maxSeverity = .medium }
            case .remoteAccessURLScheme:
                if .medium > maxSeverity { maxSeverity = .medium }
            case .remoteAccessAppInstalled:
                if .high > maxSeverity { maxSeverity = .high }
            case .replayKitExternal:
                if .high > maxSeverity { maxSeverity = .high }
            }
        }

        return maxSeverity
    }
}
