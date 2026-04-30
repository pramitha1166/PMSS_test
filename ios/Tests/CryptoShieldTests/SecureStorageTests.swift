// PMSS - PayMedia Mobile Security Suite
// SecureStorageTests.swift - Tests for secure storage
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import CryptoShield
@testable import Core

final class SecureStorageTests: XCTestCase {

    private let testKeyPrefix = "com.paymedia.pmss.test."

    override func tearDown() async throws {
        // Clean up test keys
        let storage = SecureStorage.shared
        for i in 0..<10 {
            try? await storage.remove(forKey: "\(testKeyPrefix)\(i)")
        }
        try? await storage.remove(forKey: "\(testKeyPrefix)string")
        try? await storage.remove(forKey: "\(testKeyPrefix)data")
        try? await storage.remove(forKey: "\(testKeyPrefix)codable")
        try? await storage.remove(forKey: "\(testKeyPrefix)overwrite")
        try? await storage.remove(forKey: "\(testKeyPrefix)empty")
        try? await storage.remove(forKey: "\(testKeyPrefix)large")
        try? await storage.remove(forKey: "\(testKeyPrefix)unicode")
        try await super.tearDown()
    }

    // MARK: - String Operations

    func testPutAndGetString() async throws {
        let storage = SecureStorage.shared
        let key = "\(testKeyPrefix)string"
        let value = "test-secret-value"

        try await storage.put(string: value, forKey: key)
        let retrieved = try await storage.getString(forKey: key)

        XCTAssertEqual(retrieved, value)
    }

    func testGetStringNotFound() async {
        let storage = SecureStorage.shared
        do {
            _ = try await storage.getString(forKey: "\(testKeyPrefix)nonexistent")
            XCTFail("Should have thrown keyNotFound")
        } catch let error as SecureStorage.SecureStorageError {
            if case .keyNotFound = error {
                // Expected
            } else {
                XCTFail("Expected keyNotFound, got: \(error)")
            }
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }

    func testGetStringIfPresent() async throws {
        let storage = SecureStorage.shared
        let key = "\(testKeyPrefix)string"
        let value = "optional-value"

        // Should return nil when not present
        let notPresent = await storage.getStringIfPresent(forKey: key)
        XCTAssertNil(notPresent)

        // Should return value when present
        try await storage.put(string: value, forKey: key)
        let present = await storage.getStringIfPresent(forKey: key)
        XCTAssertEqual(present, value)
    }

    func testPutStringOverwrite() async throws {
        let storage = SecureStorage.shared
        let key = "\(testKeyPrefix)overwrite"

        try await storage.put(string: "first", forKey: key)
        try await storage.put(string: "second", forKey: key)

        let retrieved = try await storage.getString(forKey: key)
        XCTAssertEqual(retrieved, "second")
    }

    func testUnicodeString() async throws {
        let storage = SecureStorage.shared
        let key = "\(testKeyPrefix)unicode"
        let value = "Unicode test: \u{1F512}\u{1F510}\u{1F511} (locks and keys)"

        try await storage.put(string: value, forKey: key)
        let retrieved = try await storage.getString(forKey: key)

        XCTAssertEqual(retrieved, value)
    }

    // MARK: - Data Operations

    func testPutAndGetData() async throws {
        let storage = SecureStorage.shared
        let key = "\(testKeyPrefix)data"
        let value = Data([0x01, 0x02, 0x03, 0x04, 0x05])

        try await storage.put(data: value, forKey: key)
        let retrieved = try await storage.get(forKey: key)

        XCTAssertEqual(retrieved, value)
    }

    func testGetDataIfPresent() async throws {
        let storage = SecureStorage.shared
        let key = "\(testKeyPrefix)data"

        let notPresent = await storage.getIfPresent(forKey: key)
        XCTAssertNil(notPresent)

        try await storage.put(data: Data([0xFF]), forKey: key)
        let present = await storage.getIfPresent(forKey: key)
        XCTAssertNotNil(present)
    }

    func testEmptyData() async throws {
        let storage = SecureStorage.shared
        let key = "\(testKeyPrefix)empty"
        let emptyData = Data()

        try await storage.put(data: emptyData, forKey: key)
        let retrieved = try await storage.get(forKey: key)

        XCTAssertEqual(retrieved, emptyData)
    }

    func testLargeData() async throws {
        let storage = SecureStorage.shared
        let key = "\(testKeyPrefix)large"

        // 100 KB of data
        var largeData = Data(count: 100_000)
        _ = largeData.withUnsafeMutableBytes { buffer in
            SecRandomCopyBytes(kSecRandomDefault, buffer.count, buffer.baseAddress!)
        }

        try await storage.put(data: largeData, forKey: key)
        let retrieved = try await storage.get(forKey: key)

        XCTAssertEqual(retrieved, largeData)
    }

    // MARK: - Codable Operations

    func testPutAndGetCodable() async throws {
        struct TestModel: Codable, Equatable {
            let name: String
            let value: Int
            let nested: NestedModel

            struct NestedModel: Codable, Equatable {
                let flag: Bool
            }
        }

        let storage = SecureStorage.shared
        let key = "\(testKeyPrefix)codable"
        let model = TestModel(name: "test", value: 42, nested: .init(flag: true))

        try await storage.put(model, forKey: key)
        let retrieved = try await storage.get(TestModel.self, forKey: key)

        XCTAssertEqual(retrieved, model)
    }

    func testGetCodableIfPresent() async throws {
        struct SimpleModel: Codable, Equatable {
            let id: Int
        }

        let storage = SecureStorage.shared
        let key = "\(testKeyPrefix)codable"

        let notPresent = await storage.getIfPresent(SimpleModel.self, forKey: key)
        XCTAssertNil(notPresent)

        try await storage.put(SimpleModel(id: 1), forKey: key)
        let present = await storage.getIfPresent(SimpleModel.self, forKey: key)
        XCTAssertEqual(present?.id, 1)
    }

    // MARK: - Removal

    func testRemove() async throws {
        let storage = SecureStorage.shared
        let key = "\(testKeyPrefix)string"

        try await storage.put(string: "to-remove", forKey: key)
        try await storage.remove(forKey: key)

        let result = await storage.getStringIfPresent(forKey: key)
        XCTAssertNil(result)
    }

    func testRemoveNonexistent() async throws {
        let storage = SecureStorage.shared
        // Should not throw
        try await storage.remove(forKey: "\(testKeyPrefix)nonexistent")
    }

    // MARK: - Contains

    func testContains() async throws {
        let storage = SecureStorage.shared
        let key = "\(testKeyPrefix)string"

        let beforeInsert = await storage.contains(key: key)
        XCTAssertFalse(beforeInsert)

        try await storage.put(string: "exists", forKey: key)

        let afterInsert = await storage.contains(key: key)
        XCTAssertTrue(afterInsert)
    }

    // MARK: - Error Types

    func testSecureStorageErrorKeyNotFound() {
        let error = SecureStorage.SecureStorageError.keyNotFound("testKey")
        XCTAssertNotNil(error)
    }

    func testSecureStorageErrorEncryptionFailed() {
        let error = SecureStorage.SecureStorageError.encryptionFailed("test reason")
        XCTAssertNotNil(error)
    }

    func testSecureStorageErrorDecryptionFailed() {
        let error = SecureStorage.SecureStorageError.decryptionFailed("test reason")
        XCTAssertNotNil(error)
    }

    func testSecureStorageErrorKeychainError() {
        let error = SecureStorage.SecureStorageError.keychainError(status: -25300)
        XCTAssertNotNil(error)
    }
}
