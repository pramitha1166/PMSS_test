// PMSS - PayMedia Mobile Security Suite
// SecureChannelTests.swift - Tests for secure channel and key agreement
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
import CryptoKit
@testable import CryptoShield
@testable import Core

final class SecureChannelTests: XCTestCase {

    // MARK: - Key Agreement Tests

    func testGenerateEphemeralKeyPair() async throws {
        let keyManager = KeyAgreementManager(secureEnclaveAvailable: false)
        let publicKey = try await keyManager.generateEphemeralKeyPair()

        XCTAssertFalse(publicKey.isEmpty)
        // P-256 uncompressed public key should be 65 bytes (0x04 || x || y)
        XCTAssertEqual(publicKey.count, 65)
    }

    func testKeyAgreementBetweenTwoPeers() async throws {
        let aliceKeyManager = KeyAgreementManager(secureEnclaveAvailable: false)
        let bobKeyManager = KeyAgreementManager(secureEnclaveAvailable: false)

        // Generate key pairs
        let alicePublicKey = try await aliceKeyManager.generateEphemeralKeyPair()
        let bobPublicKey = try await bobKeyManager.generateEphemeralKeyPair()

        // Perform key agreement
        let aliceSessionKeys = try await aliceKeyManager.performKeyAgreement(
            peerPublicKeyData: bobPublicKey
        )
        let bobSessionKeys = try await bobKeyManager.performKeyAgreement(
            peerPublicKeyData: alicePublicKey
        )

        // Both sides should derive the same encryption key
        let aliceEncKeyData = aliceSessionKeys.encryptionKey.withUnsafeBytes { Data(Array($0)) }
        let bobEncKeyData = bobSessionKeys.encryptionKey.withUnsafeBytes { Data(Array($0)) }
        XCTAssertEqual(aliceEncKeyData, bobEncKeyData)

        // Both sides should derive the same authentication key
        let aliceAuthKeyData = aliceSessionKeys.authenticationKey.withUnsafeBytes { Data(Array($0)) }
        let bobAuthKeyData = bobSessionKeys.authenticationKey.withUnsafeBytes { Data(Array($0)) }
        XCTAssertEqual(aliceAuthKeyData, bobAuthKeyData)
    }

    func testKeyAgreementFailsWithoutKeyGeneration() async {
        let keyManager = KeyAgreementManager(secureEnclaveAvailable: false)

        // Generate a dummy peer public key
        let peerKey = P256.KeyAgreement.PrivateKey().publicKey.x963Representation

        do {
            _ = try await keyManager.performKeyAgreement(peerPublicKeyData: peerKey)
            XCTFail("Should have thrown an error")
        } catch {
            // Expected: no ephemeral key generated
        }
    }

    func testKeyAgreementFailsWithInvalidPeerKey() async throws {
        let keyManager = KeyAgreementManager(secureEnclaveAvailable: false)
        _ = try await keyManager.generateEphemeralKeyPair()

        let invalidPeerKey = Data(repeating: 0xFF, count: 65)

        do {
            _ = try await keyManager.performKeyAgreement(peerPublicKeyData: invalidPeerKey)
            XCTFail("Should have thrown an error")
        } catch {
            // Expected: invalid peer public key
        }
    }

    func testClearEphemeralKeys() async throws {
        let keyManager = KeyAgreementManager(secureEnclaveAvailable: false)
        _ = try await keyManager.generateEphemeralKeyPair()

        let hasKey = await keyManager.hasEphemeralKey
        XCTAssertTrue(hasKey)

        await keyManager.clearEphemeralKeys()

        let hasKeyAfterClear = await keyManager.hasEphemeralKey
        XCTAssertFalse(hasKeyAfterClear)
    }

    func testDeriveKey() async {
        let keyManager = KeyAgreementManager(secureEnclaveAvailable: false)

        let sharedSecret = Data(repeating: 0xAB, count: 32)
        let salt = Data("test-salt".utf8)
        let info = Data("test-info".utf8)

        let key = await keyManager.deriveKey(
            from: sharedSecret,
            salt: salt,
            info: info,
            outputByteCount: 32
        )

        let keyData = key.withUnsafeBytes { Data(Array($0)) }
        XCTAssertEqual(keyData.count, 32)
    }

    // MARK: - Secure Channel Encrypt/Decrypt Tests

    func testEncryptAndDecrypt() async throws {
        let channel = SecureChannel.shared

        // Set up session with pre-derived keys
        let encKey = SymmetricKey(size: .bits256)
        let authKey = SymmetricKey(size: .bits256)
        await channel.establish(encryptionKey: encKey, authenticationKey: authKey)

        let isEstablished = await channel.isEstablished
        XCTAssertTrue(isEstablished)

        // Encrypt
        let plaintext = Data("Hello, secure channel!".utf8)
        let encrypted = try await channel.encrypt(plaintext)

        XCTAssertFalse(encrypted.nonce.isEmpty)
        XCTAssertFalse(encrypted.timestamp.isEmpty)
        XCTAssertFalse(encrypted.ciphertext.isEmpty)
        XCTAssertFalse(encrypted.hmac.isEmpty)

        // Decrypt
        let decrypted = try await channel.decrypt(encrypted)
        XCTAssertEqual(decrypted, plaintext)

        await channel.teardown()
    }

    func testEncryptFailsWithoutSession() async {
        let channel = SecureChannel.shared
        await channel.teardown()

        let plaintext = Data("test".utf8)
        do {
            _ = try await channel.encrypt(plaintext)
            XCTFail("Should have thrown noSessionKeys error")
        } catch {
            // Expected
        }
    }

    func testDecryptFailsWithoutSession() async {
        let channel = SecureChannel.shared
        await channel.teardown()

        let message = SecureChannel.EncryptedMessage(
            nonce: "AAAA",
            timestamp: "2025-01-01T00:00:00.000Z",
            ciphertext: "BBBB",
            hmac: "cccc"
        )

        do {
            _ = try await channel.decrypt(message)
            XCTFail("Should have thrown noSessionKeys error")
        } catch {
            // Expected
        }
    }

    func testReplayDetection() async throws {
        let channel = SecureChannel.shared

        let encKey = SymmetricKey(size: .bits256)
        let authKey = SymmetricKey(size: .bits256)
        await channel.establish(encryptionKey: encKey, authenticationKey: authKey)

        let plaintext = Data("test replay".utf8)
        let encrypted = try await channel.encrypt(plaintext)

        // First decryption should succeed
        let decrypted = try await channel.decrypt(encrypted)
        XCTAssertEqual(decrypted, plaintext)

        // Second decryption with same message should fail (replay)
        do {
            _ = try await channel.decrypt(encrypted)
            XCTFail("Should have detected replay")
        } catch let error as SecureChannel.SecureChannelError {
            if case .replayDetected = error {
                // Expected
            } else {
                XCTFail("Expected replayDetected, got: \(error)")
            }
        }

        await channel.teardown()
    }

    func testHMACVerificationFailure() async throws {
        let channel = SecureChannel.shared

        let encKey = SymmetricKey(size: .bits256)
        let authKey = SymmetricKey(size: .bits256)
        await channel.establish(encryptionKey: encKey, authenticationKey: authKey)

        let plaintext = Data("test hmac".utf8)
        let encrypted = try await channel.encrypt(plaintext)

        // Tamper with the HMAC
        let tampered = SecureChannel.EncryptedMessage(
            nonce: encrypted.nonce,
            timestamp: encrypted.timestamp,
            ciphertext: encrypted.ciphertext,
            hmac: String(repeating: "0", count: 64) // Invalid HMAC
        )

        do {
            _ = try await channel.decrypt(tampered)
            XCTFail("Should have detected HMAC failure")
        } catch let error as SecureChannel.SecureChannelError {
            if case .hmacVerificationFailed = error {
                // Expected
            } else {
                XCTFail("Expected hmacVerificationFailed, got: \(error)")
            }
        }

        await channel.teardown()
    }

    func testTimestampExpiry() async throws {
        let channel = SecureChannel.shared

        let encKey = SymmetricKey(size: .bits256)
        let authKey = SymmetricKey(size: .bits256)
        await channel.establish(encryptionKey: encKey, authenticationKey: authKey)
        await channel.configure(windowSeconds: 5, maxCacheSize: 100)

        // Create an encrypted message manually with an old timestamp
        let plaintext = Data("test expiry".utf8)
        let encrypted = try await channel.encrypt(plaintext)

        // Create a message with an expired timestamp
        let oldTimestamp = ISO8601DateFormatter().string(from: Date().addingTimeInterval(-60))
        let expiredMessage = SecureChannel.EncryptedMessage(
            nonce: encrypted.nonce,
            timestamp: oldTimestamp,
            ciphertext: encrypted.ciphertext,
            hmac: encrypted.hmac
        )

        do {
            _ = try await channel.decrypt(expiredMessage)
            XCTFail("Should have detected timestamp expiry")
        } catch let error as SecureChannel.SecureChannelError {
            if case .timestampExpired = error {
                // Expected
            } else {
                XCTFail("Expected timestampExpired, got: \(error)")
            }
        }

        await channel.teardown()
    }

    func testChannelTeardown() async throws {
        let channel = SecureChannel.shared

        let encKey = SymmetricKey(size: .bits256)
        let authKey = SymmetricKey(size: .bits256)
        await channel.establish(encryptionKey: encKey, authenticationKey: authKey)

        let isEstablished = await channel.isEstablished
        XCTAssertTrue(isEstablished)

        await channel.teardown()

        let isEstablishedAfter = await channel.isEstablished
        XCTAssertFalse(isEstablishedAfter)
    }

    func testMultipleMessagesEncryptDecrypt() async throws {
        let channel = SecureChannel.shared

        let encKey = SymmetricKey(size: .bits256)
        let authKey = SymmetricKey(size: .bits256)
        await channel.establish(encryptionKey: encKey, authenticationKey: authKey)

        for i in 0..<10 {
            let plaintext = Data("Message \(i)".utf8)
            let encrypted = try await channel.encrypt(plaintext)
            let decrypted = try await channel.decrypt(encrypted)
            XCTAssertEqual(decrypted, plaintext)
        }

        await channel.teardown()
    }

    func testEncryptEmptyData() async throws {
        let channel = SecureChannel.shared

        let encKey = SymmetricKey(size: .bits256)
        let authKey = SymmetricKey(size: .bits256)
        await channel.establish(encryptionKey: encKey, authenticationKey: authKey)

        let plaintext = Data()
        let encrypted = try await channel.encrypt(plaintext)
        let decrypted = try await channel.decrypt(encrypted)
        XCTAssertEqual(decrypted, plaintext)

        await channel.teardown()
    }

    func testEncryptLargeData() async throws {
        let channel = SecureChannel.shared

        let encKey = SymmetricKey(size: .bits256)
        let authKey = SymmetricKey(size: .bits256)
        await channel.establish(encryptionKey: encKey, authenticationKey: authKey)

        // 1 MB of random data
        var largeData = Data(count: 1_048_576)
        _ = largeData.withUnsafeMutableBytes { buffer in
            SecRandomCopyBytes(kSecRandomDefault, buffer.count, buffer.baseAddress!)
        }

        let encrypted = try await channel.encrypt(largeData)
        let decrypted = try await channel.decrypt(encrypted)
        XCTAssertEqual(decrypted, largeData)

        await channel.teardown()
    }

    // MARK: - Encrypted Message Codable

    func testEncryptedMessageCodable() throws {
        let message = SecureChannel.EncryptedMessage(
            nonce: "dGVzdG5vbmNl",
            timestamp: "2025-01-01T00:00:00.000Z",
            ciphertext: "ZW5jcnlwdGVk",
            hmac: "abcdef0123456789"
        )

        let encoded = try JSONEncoder().encode(message)
        let decoded = try JSONDecoder().decode(SecureChannel.EncryptedMessage.self, from: encoded)

        XCTAssertEqual(decoded.nonce, message.nonce)
        XCTAssertEqual(decoded.timestamp, message.timestamp)
        XCTAssertEqual(decoded.ciphertext, message.ciphertext)
        XCTAssertEqual(decoded.hmac, message.hmac)
    }
}

// MARK: - Key Agreement Manager Tests

final class KeyAgreementManagerTests: XCTestCase {

    func testHasEphemeralKeyInitiallyFalse() async {
        let keyManager = KeyAgreementManager(secureEnclaveAvailable: false)
        let hasKey = await keyManager.hasEphemeralKey
        XCTAssertFalse(hasKey)
    }

    func testHasEphemeralKeyAfterGeneration() async throws {
        let keyManager = KeyAgreementManager(secureEnclaveAvailable: false)
        _ = try await keyManager.generateEphemeralKeyPair()

        let hasKey = await keyManager.hasEphemeralKey
        XCTAssertTrue(hasKey)
    }

    func testSessionKeysHaveCorrectSizes() async throws {
        let aliceKeyManager = KeyAgreementManager(secureEnclaveAvailable: false)
        let bobKeyManager = KeyAgreementManager(secureEnclaveAvailable: false)

        let alicePublicKey = try await aliceKeyManager.generateEphemeralKeyPair()
        _ = try await bobKeyManager.generateEphemeralKeyPair()

        let sessionKeys = try await bobKeyManager.performKeyAgreement(
            peerPublicKeyData: alicePublicKey
        )

        let encKeySize = sessionKeys.encryptionKey.withUnsafeBytes { $0.count }
        let authKeySize = sessionKeys.authenticationKey.withUnsafeBytes { $0.count }

        XCTAssertEqual(encKeySize, 32, "Encryption key should be 256 bits (32 bytes)")
        XCTAssertEqual(authKeySize, 32, "Auth key should be 256 bits (32 bytes)")
        XCTAssertEqual(sessionKeys.localPublicKey.count, 65, "Public key should be 65 bytes (uncompressed P-256)")
    }
}
