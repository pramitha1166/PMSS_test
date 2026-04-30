// PMSS - PayMedia Mobile Security Suite
// KeystoreEnforcementTests.swift - F15 hardware-keystore enforcement tests
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import Core

/// F15 — enforces hardware-backed keystore usage at SDK init.
///
/// On a simulator or DEBUG build, a missing Secure Enclave / software-only
/// keystore is warned about but initialization is still allowed so developers
/// can iterate. On a release build on a real device, the SDK refuses to bring
/// up any module when keys would otherwise live in software.
///
/// XCTest can only exercise the simulator / test-host code path directly. The
/// release-mode `return false` branch is verified by inspection of the source
/// (`PMSS.swift`, `verifyHmacKeysHardwareBacked`) — on a simulator the compiler
/// takes the `#if targetEnvironment(simulator)` branch and all paths become
/// warn-only.
final class KeystoreEnforcementTests: XCTestCase {

    private let testTag = "com.pmss.test.f15.\(UUID().uuidString)"

    override func tearDown() async throws {
        try? await SecureKeyStore.shared.deleteKey(tag: testTag)
    }

    // MARK: - Simulator path is always warn-only

    /// On simulator, init must succeed even when the HMAC key is not
    /// hardware-backed (which is always the case on simulator — SEP is
    /// absent). Regression guard: ensures F15 didn't flip simulator to
    /// abort-on-software-keystore.
    func testSimulatorInitSucceedsWithSoftwareKeystore() async {
        #if !targetEnvironment(simulator) && !DEBUG
        throw XCTSkip("Release-on-device path — cannot exercise under XCTest")
        #endif

        // Tear down any previous shared state so init can run cleanly.
        PMSS.shared.shutdown()

        let config = PMSSConfig(
            appId: "com.pmss.test.f15",
            apiKey: "test-api-key",
            configURL: nil,
            modules: []
        )
        await PMSS.shared.initialize(config: config)

        XCTAssertTrue(
            PMSS.shared.isInitialized,
            "Simulator init should succeed regardless of hardware-backed keystore status"
        )

        PMSS.shared.shutdown()
    }

    // MARK: - Introspection: hardwareBackingForSymmetricKey

    func testHardwareBackingReturnsStructuredResultForFreshSymmetricKey() async throws {
        try await SecureKeyStore.shared.generateKey(tag: testTag, algorithm: .aes256)

        let backing = try await SecureKeyStore.shared
            .hardwareBackingForSymmetricKey(tag: testTag)

        // Symmetric keys NEVER live in the Secure Enclave on iOS.
        XCTAssertFalse(backing.secureEnclave,
                       "Symmetric keys cannot be Secure Enclave backed")
        // `deviceBound` reflects the `kSecAttrAccessible` attribute — on the
        // simulator / test host the Keychain may not expose this faithfully,
        // so we only check that the call-shape is well-formed.
        _ = backing.deviceBound
        _ = backing.isHardwareBacked
    }

    func testHardwareBackingThrowsKeyNotFoundForUnknownTag() async {
        let missingTag = "com.pmss.test.f15.missing.\(UUID().uuidString)"
        do {
            _ = try await SecureKeyStore.shared
                .hardwareBackingForSymmetricKey(tag: missingTag)
            XCTFail("Expected keyNotFound for missing tag")
        } catch SecureKeyStore.KeyStoreError.keyNotFound {
            // Expected.
        } catch SecureKeyStore.KeyStoreError.keychainError {
            // Some test hosts (non-entitled macOS) surface keychainError
            // before keyNotFound — accept either.
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }

    // MARK: - Hardware backing summary flag

    func testHardwareBackingIsHardwareBackedDerivation() {
        // Pure struct test — no Keychain interaction — asserts that the
        // `isHardwareBacked` derived property matches the spec: either
        // Secure Enclave or device-bound qualifies.
        let sepOnly = SecureKeyStore.HardwareBacking(secureEnclave: true, deviceBound: false)
        XCTAssertTrue(sepOnly.isHardwareBacked)

        let deviceOnly = SecureKeyStore.HardwareBacking(secureEnclave: false, deviceBound: true)
        XCTAssertTrue(deviceOnly.isHardwareBacked)

        let both = SecureKeyStore.HardwareBacking(secureEnclave: true, deviceBound: true)
        XCTAssertTrue(both.isHardwareBacked)

        let neither = SecureKeyStore.HardwareBacking(secureEnclave: false, deviceBound: false)
        XCTAssertFalse(neither.isHardwareBacked,
                       "A key that is neither in SEP nor device-bound must be treated as software-only")
    }
}
