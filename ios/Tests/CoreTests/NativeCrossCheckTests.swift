// PMSS - PayMedia Mobile Security Suite
// NativeCrossCheckTests.swift - F7 unit tests
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import Core
import PMSSNativeProbe

final class NativeCrossCheckTests: XCTestCase {

    override func setUp() {
        super.setUp()
        NativeCrossCheck._resetCachedKeyForTesting()
    }

    // MARK: - Session key

    func testSessionKeyIsStableAcrossCalls() {
        var a = [UInt8](repeating: 0, count: 32)
        var b = [UInt8](repeating: 0, count: 32)
        _ = a.withUnsafeMutableBufferPointer { pmss_native_get_session_key($0.baseAddress!) }
        _ = b.withUnsafeMutableBufferPointer { pmss_native_get_session_key($0.baseAddress!) }
        XCTAssertEqual(a, b, "Session key must be stable within the process")
    }

    func testSessionKeyIsNotAllZero() {
        var a = [UInt8](repeating: 0, count: 32)
        _ = a.withUnsafeMutableBufferPointer { pmss_native_get_session_key($0.baseAddress!) }
        XCTAssertFalse(a.allSatisfy { $0 == 0 }, "Session key must be non-zero")
    }

    // MARK: - HMAC validity

    func testJailbreakCrossCheckReturnsValidHMAC() {
        let v = NativeCrossCheck.crossCheckJailbreak(swiftResult: false)
        XCTAssertTrue(v.hmacValid, "HMAC must verify when binary is unhooked")
    }

    func testFridaCrossCheckReturnsValidHMAC() {
        let v = NativeCrossCheck.crossCheckFrida(swiftResult: false)
        XCTAssertTrue(v.hmacValid, "HMAC must verify when binary is unhooked")
    }

    func testSimulatorCrossCheckReturnsValidHMAC() {
        let v = NativeCrossCheck.crossCheckSimulator(swiftResult: false)
        XCTAssertTrue(v.hmacValid)
    }

    // MARK: - Nonce freshness

    func testDifferentCallsProduceDifferentBuffers() {
        // Two consecutive calls use different nonces, so if HMAC is
        // properly keyed over the nonce the MAC bytes must differ.
        var buf1 = [UInt8](repeating: 0, count: Int(PMSS_CHECK_BUF_SIZE))
        var buf2 = [UInt8](repeating: 0, count: Int(PMSS_CHECK_BUF_SIZE))
        _ = buf1.withUnsafeMutableBufferPointer {
            pmss_native_frida_check(0xAAAA_BBBB_CCCC_DDDD, $0.baseAddress!, Int(PMSS_CHECK_BUF_SIZE))
        }
        _ = buf2.withUnsafeMutableBufferPointer {
            pmss_native_frida_check(0x1111_2222_3333_4444, $0.baseAddress!, Int(PMSS_CHECK_BUF_SIZE))
        }
        // detected + count bytes may match, but MAC (bytes 3..35) must differ.
        XCTAssertNotEqual(Array(buf1[3..<35]), Array(buf2[3..<35]))
    }

    // MARK: - Agreement / divergence

    func testVerdictAgreedWhenResultsMatch() {
        let v = NativeCrossCheck.crossCheckFrida(swiftResult: false)
        // On a clean SPM host, native should also report false; if for
        // some reason native decides true (e.g., DYLD_INSERT_LIBRARIES
        // in a CI env), skip the strict agreement assertion.
        if v.nativeResult == false {
            XCTAssertTrue(v.agreed)
        }
    }

    func testBufferTooSmallReturnsMinusOne() {
        var tiny = [UInt8](repeating: 0, count: 8)
        let n = tiny.withUnsafeMutableBufferPointer {
            pmss_native_jailbreak_check(0, $0.baseAddress!, 8)
        }
        XCTAssertEqual(n, -1)
    }
}
