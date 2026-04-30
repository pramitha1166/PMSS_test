// PMSS - PayMedia Mobile Security Suite
// MemoryProtectorTests.swift - Tests for memory protection
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import CryptoShield
@testable import Core

final class MemoryProtectorTests: XCTestCase {

    private var protector: MemoryProtector!

    override func setUp() {
        super.setUp()
        protector = MemoryProtector.shared
    }

    override func tearDown() {
        protector.stop()
        protector = nil
        super.tearDown()
    }

    // MARK: - Lifecycle

    func testInitialState() {
        XCTAssertFalse(protector.isActive)
    }

    func testStartSetsActive() {
        protector.start()
        XCTAssertTrue(protector.isActive)
    }

    func testStopClearsActive() {
        protector.start()
        XCTAssertTrue(protector.isActive)

        protector.stop()
        XCTAssertFalse(protector.isActive)
    }

    func testDoubleStartIsIdempotent() {
        protector.start()
        protector.start()
        XCTAssertTrue(protector.isActive)
    }

    func testStopBeforeStartIsSafe() {
        protector.stop()
        XCTAssertFalse(protector.isActive)
    }

    func testStartWithCustomDelay() {
        protector.start(clipboardDelay: 120)
        XCTAssertTrue(protector.isActive)
    }

    // MARK: - Cleanup Handler Registration

    func testRegisterCleanupHandler() {
        protector.registerCleanupHandler(identifier: "test") {
            // No-op handler
        }
        // Should not crash
    }

    func testUnregisterCleanupHandler() {
        protector.registerCleanupHandler(identifier: "test") {
            // No-op handler
        }
        protector.unregisterCleanupHandler(identifier: "test")
        // Should not crash
    }

    func testUnregisterNonexistentHandler() {
        protector.unregisterCleanupHandler(identifier: "nonexistent")
        // Should not crash
    }

    func testCleanupHandlerIsInvoked() {
        let expectation = XCTestExpectation(description: "Cleanup handler invoked")

        protector.registerCleanupHandler(identifier: "test") {
            expectation.fulfill()
        }

        protector.clearAllSensitiveData()
        wait(for: [expectation], timeout: 2)
    }

    func testMultipleCleanupHandlers() {
        let expectation1 = XCTestExpectation(description: "Handler 1 invoked")
        let expectation2 = XCTestExpectation(description: "Handler 2 invoked")

        protector.registerCleanupHandler(identifier: "handler1") {
            expectation1.fulfill()
        }
        protector.registerCleanupHandler(identifier: "handler2") {
            expectation2.fulfill()
        }

        protector.clearAllSensitiveData()
        wait(for: [expectation1, expectation2], timeout: 2)
    }

    func testReplacingCleanupHandler() {
        var callCount = 0

        protector.registerCleanupHandler(identifier: "test") {
            callCount += 10
        }

        // Replace with a new handler
        protector.registerCleanupHandler(identifier: "test") {
            callCount += 1
        }

        protector.clearAllSensitiveData()

        // Only the replacement handler should run
        XCTAssertEqual(callCount, 1)
    }

    // MARK: - Clipboard

    func testClearClipboard() {
        // Should not crash even without UIKit
        protector.clearClipboard()
    }

    func testScheduleClipboardClear() {
        // Should not crash
        protector.scheduleClipboardClear()
    }

    // MARK: - Memory Zeroing

    func testZeroMemoryData() {
        var data = Data([0x01, 0x02, 0x03, 0x04, 0x05])
        MemoryProtector.zeroMemory(&data)

        // All bytes should be zero
        for byte in data {
            XCTAssertEqual(byte, 0)
        }
    }

    func testZeroMemoryEmptyData() {
        var data = Data()
        // Should not crash
        MemoryProtector.zeroMemory(&data)
    }

    func testZeroMemoryBytes() {
        var bytes: [UInt8] = [0x01, 0x02, 0x03, 0x04, 0x05]
        MemoryProtector.zeroMemory(&bytes)

        for byte in bytes {
            XCTAssertEqual(byte, 0)
        }
    }

    func testZeroMemoryEmptyBytes() {
        var bytes: [UInt8] = []
        // Should not crash
        MemoryProtector.zeroMemory(&bytes)
    }

    func testZeroMemoryLargeBuffer() {
        var data = Data(repeating: 0xFF, count: 10_000)
        MemoryProtector.zeroMemory(&data)

        for byte in data {
            XCTAssertEqual(byte, 0)
        }
    }

    // MARK: - Thread Safety

    func testConcurrentCleanupHandlerRegistration() async {
        await withTaskGroup(of: Void.self) { group in
            for i in 0..<20 {
                group.addTask { [protector] in
                    protector!.registerCleanupHandler(identifier: "handler-\(i)") {
                        // No-op
                    }
                }
            }
        }
        // Should not crash due to race conditions
    }

    func testConcurrentClearAndRegister() async {
        await withTaskGroup(of: Void.self) { group in
            for i in 0..<10 {
                group.addTask { [protector] in
                    protector!.registerCleanupHandler(identifier: "handler-\(i)") {
                        // No-op
                    }
                }
                group.addTask { [protector] in
                    protector!.clearAllSensitiveData()
                }
            }
        }
        // Should not crash due to race conditions
    }

    // MARK: - Sendable Conformance

    func testMemoryProtectorIsSendable() {
        let sendable: any Sendable = protector as Any as! any Sendable
        XCTAssertNotNil(sendable)
    }
}

// MARK: - SecureData Tests

final class SecureDataTests: XCTestCase {

    func testSecureDataFromData() {
        let data = Data([0x01, 0x02, 0x03])
        let secure = SecureData(data)

        XCTAssertEqual(secure.data, data)
        XCTAssertEqual(secure.count, 3)
        XCTAssertFalse(secure.isEmpty)
    }

    func testSecureDataFromBytes() {
        let bytes: [UInt8] = [0x01, 0x02, 0x03]
        let secure = SecureData(bytes)

        XCTAssertEqual(secure.data, Data(bytes))
        XCTAssertEqual(secure.count, 3)
    }

    func testSecureDataFromString() {
        let secure = SecureData("hello")

        XCTAssertEqual(secure.data, Data("hello".utf8))
        XCTAssertFalse(secure.isEmpty)
    }

    func testSecureDataFromCount() {
        let secure = SecureData(count: 32)

        XCTAssertEqual(secure.count, 32)
        XCTAssertFalse(secure.isEmpty)
    }

    func testSecureDataEmpty() {
        let secure = SecureData(Data())

        XCTAssertTrue(secure.isEmpty)
        XCTAssertEqual(secure.count, 0)
    }

    func testSecureDataWithDataClosure() {
        let secure = SecureData(Data([0x01, 0x02, 0x03]))

        let result = secure.withData { data in
            data.count
        }
        XCTAssertEqual(result, 3)
    }

    func testSecureDataExplicitZero() {
        let secure = SecureData(Data([0x01, 0x02, 0x03]))
        secure.zero()

        // All bytes should be zeroed
        for byte in secure.data {
            XCTAssertEqual(byte, 0)
        }
    }

    func testSecureDataAppend() {
        let secure = SecureData(Data([0x01, 0x02]))
        secure.append(Data([0x03, 0x04]))

        XCTAssertEqual(secure.count, 4)
        XCTAssertEqual(secure.data, Data([0x01, 0x02, 0x03, 0x04]))
    }

    func testSecureDataAutoZerosOnDeinit() {
        // We cannot directly verify deinit behavior in tests,
        // but we verify the zero() method works which is called from deinit
        var data = Data([0xFF, 0xFE, 0xFD])
        let secure = SecureData(data)
        secure.zero()

        for byte in secure.data {
            XCTAssertEqual(byte, 0)
        }

        // Clean up
        MemoryProtector.zeroMemory(&data)
    }

    func testSecureDataWithUnsafeMutableBytes() {
        let secure = SecureData(Data([0x01, 0x02, 0x03]))

        secure.withUnsafeMutableBytes { buffer in
            guard let baseAddress = buffer.baseAddress else { return }
            memset(baseAddress, 0xFF, buffer.count)
        }

        // All bytes should now be 0xFF
        for byte in secure.data {
            XCTAssertEqual(byte, 0xFF)
        }
    }

    func testSecureDataIsSendable() {
        let secure: any Sendable = SecureData("test")
        XCTAssertNotNil(secure)
    }
}
