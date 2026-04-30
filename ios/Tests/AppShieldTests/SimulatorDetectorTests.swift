// PMSS - PayMedia Mobile Security Suite
// SimulatorDetectorTests.swift - Tests for simulator detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import AppShield

final class SimulatorDetectorTests: XCTestCase {

    private var detector: SimulatorDetector!

    override func setUp() {
        super.setUp()
        detector = SimulatorDetector()
    }

    override func tearDown() {
        detector = nil
        super.tearDown()
    }

    // MARK: - Full Detection

    func testDetectReturnsResult() {
        let result = detector.detect()
        XCTAssertNotNil(result)

        if result.isDetected {
            XCTAssertFalse(result.triggeredSignals.isEmpty)
        } else {
            XCTAssertTrue(result.triggeredSignals.isEmpty)
        }
    }

    func testDetectConsistency() {
        let result1 = detector.detect()
        let result2 = detector.detect()

        XCTAssertEqual(result1.isDetected, result2.isDetected)
        XCTAssertEqual(result1.triggeredSignals.count, result2.triggeredSignals.count)
    }

    // MARK: - Individual Checks

    func testCheckSimulatorEnvironment() {
        let result = detector.checkSimulatorEnvironment()
        XCTAssertNotNil(result)

        // When running on simulator, SIMULATOR_DEVICE_NAME should be set
        #if targetEnvironment(simulator)
        XCTAssertTrue(result, "Simulator environment variable should be present on simulator")
        #endif
    }

    func testCheckSimulatorArchitecture() {
        let result = detector.checkSimulatorArchitecture()
        XCTAssertNotNil(result)

        #if arch(x86_64) && (os(iOS) || os(tvOS) || os(watchOS))
        XCTAssertTrue(result, "x86_64 architecture on iOS should indicate simulator")
        #endif
    }

    func testCheckSimulatorPaths() {
        let result = detector.checkSimulatorPaths()
        XCTAssertNotNil(result)

        // On macOS (where tests typically run), Xcode paths may exist
        #if targetEnvironment(simulator)
        // Xcode.app should exist in the simulator environment
        XCTAssertTrue(result, "Simulator paths should be found on simulator")
        #endif
    }

    func testCheckCompileTimeFlag() {
        let result = detector.checkCompileTimeFlag()

        #if targetEnvironment(simulator)
        XCTAssertTrue(result, "Compile-time flag should be true on simulator")
        #else
        XCTAssertFalse(result, "Compile-time flag should be false on real device")
        #endif
    }

    func testCheckDeviceModel() {
        let result = detector.checkDeviceModel()
        XCTAssertNotNil(result)
    }

    // MARK: - Debug Build Detection

    func testIsDebugBuild() {
        let isDebug = detector.isDebugBuild
        #if DEBUG
        XCTAssertTrue(isDebug, "isDebugBuild should be true in DEBUG configuration")
        #else
        XCTAssertFalse(isDebug, "isDebugBuild should be false in release configuration")
        #endif
    }

    // MARK: - Signal Enumeration

    func testAllSignalCasesAreCovered() {
        let allCases = SimulatorDetectionResult.Signal.allCases
        XCTAssertEqual(allCases.count, 5)
        XCTAssertTrue(allCases.contains(.simulatorEnvVariable))
        XCTAssertTrue(allCases.contains(.simulatorArchitecture))
        XCTAssertTrue(allCases.contains(.simulatorPaths))
        XCTAssertTrue(allCases.contains(.compileTimeFlag))
        XCTAssertTrue(allCases.contains(.simulatorDeviceModel))
    }

    func testSignalRawValues() {
        XCTAssertEqual(SimulatorDetectionResult.Signal.simulatorEnvVariable.rawValue, "simulatorEnvVariable")
        XCTAssertEqual(SimulatorDetectionResult.Signal.simulatorArchitecture.rawValue, "simulatorArchitecture")
        XCTAssertEqual(SimulatorDetectionResult.Signal.simulatorPaths.rawValue, "simulatorPaths")
        XCTAssertEqual(SimulatorDetectionResult.Signal.compileTimeFlag.rawValue, "compileTimeFlag")
        XCTAssertEqual(SimulatorDetectionResult.Signal.simulatorDeviceModel.rawValue, "simulatorDeviceModel")
    }

    // MARK: - Result Model

    func testSimulatorDetectionResultNotDetected() {
        let result = SimulatorDetectionResult(isDetected: false, triggeredSignals: [])
        XCTAssertFalse(result.isDetected)
        XCTAssertTrue(result.triggeredSignals.isEmpty)
    }

    func testSimulatorDetectionResultDetected() {
        let result = SimulatorDetectionResult(
            isDetected: true,
            triggeredSignals: [.simulatorEnvVariable, .compileTimeFlag]
        )
        XCTAssertTrue(result.isDetected)
        XCTAssertEqual(result.triggeredSignals.count, 2)
    }

    func testSimulatorDetectionResultAllSignals() {
        let result = SimulatorDetectionResult(
            isDetected: true,
            triggeredSignals: SimulatorDetectionResult.Signal.allCases
        )
        XCTAssertTrue(result.isDetected)
        XCTAssertEqual(result.triggeredSignals.count, 5)
    }

    // MARK: - Thread Safety

    func testDetectorIsSendable() {
        let sendableDetector: any Sendable = detector as Any as! any Sendable
        XCTAssertNotNil(sendableDetector)
    }

    func testConcurrentDetection() async {
        await withTaskGroup(of: SimulatorDetectionResult.self) { group in
            for _ in 0..<10 {
                group.addTask { [detector] in
                    detector!.detect()
                }
            }

            var results: [SimulatorDetectionResult] = []
            for await result in group {
                results.append(result)
            }

            let firstResult = results.first!
            for result in results {
                XCTAssertEqual(result.isDetected, firstResult.isDetected)
            }
        }
    }

    // MARK: - Shared Instance

    func testSharedInstanceExists() {
        XCTAssertNotNil(SimulatorDetector.shared)
    }
}
