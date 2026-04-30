/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 *
 * F1 — instrumented tests for the native ECDSA-P256 verifier.
 *
 * Why instrumented and not unit:
 *   `libpmss_core.so` is an ARM/ARM64 shared library loaded via
 *   System.loadLibrary on a real Android runtime. It cannot be loaded
 *   by the JVM on the developer's host, so the equivalent JVM unit
 *   test would only ever throw UnsatisfiedLinkError — see the
 *   commented-out placeholder at the bottom of this file.
 *
 * Fixtures:
 *   Deterministic ECDSA-P256 keypair + signature triples generated
 *   offline with openssl (see the F1 deliverable notes for the exact
 *   commands). Copied into this test as byte arrays so CI needs no
 *   network access to reproduce.
 *
 * Happy-path behaviour:
 *   The bundled `EXPECTED_PUBKEY_SHA256` in `pmss_ks_verify.c` is the
 *   all-zeros placeholder; a tenant build substitutes the real hash at
 *   CI time. When the placeholder is present, `verifyKillSwitchSig`
 *   ALWAYS returns false. The [happyPath_validSignature_returnsTrue]
 *   test is therefore guarded by an assumption on the baked-in hash
 *   matching the fixture pubkey — it is wired for the tenant build,
 *   and self-skips until then. The negative-path tests run
 *   unconditionally.
 */

@file:Suppress("PackageName")

package lk.paymedia.pmss.core.`native`

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.security.MessageDigest

internal class PMSSNativeVerifyTest {

    // ---------------------------------------------------------------------
    // Fixtures — generated with:
    //   openssl ecparam -name prime256v1 -genkey -noout -out priv.pem
    //   openssl ec -in priv.pem -pubout -outform DER -out pub.der
    //   printf 'PMSS kill switch payload v1 — fixture' > payload.bin
    //   openssl dgst -sha256 -sign priv.pem -out sig.bin payload.bin
    // plus a second ("wrong") keypair signing the same payload.
    // ---------------------------------------------------------------------

    private val pubkeyDer: ByteArray = byteArrayOf(
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a.toByte(), 0x86.toByte(), 0x48, 0xce.toByte(),
        0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a.toByte(), 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d,
        0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xb8.toByte(), 0xad.toByte(), 0x5a,
        0x2b, 0x42, 0xd8.toByte(), 0x7a, 0x31, 0x7c, 0x56, 0x8f.toByte(), 0x11, 0xf2.toByte(), 0xdc.toByte(),
        0x8b.toByte(), 0x22, 0x5c, 0xf9.toByte(), 0xf9.toByte(), 0xea.toByte(), 0xc5.toByte(),
        0xd1.toByte(), 0xee.toByte(), 0xf6.toByte(), 0xbd.toByte(), 0xbd.toByte(), 0x81.toByte(), 0x04, 0x36,
        0xc1.toByte(), 0x7d, 0x73, 0x39, 0xab.toByte(), 0x5d, 0x5e, 0x22, 0xe4.toByte(), 0x73,
        0x3f, 0x98.toByte(), 0x3a, 0x91.toByte(), 0x46, 0x8a.toByte(), 0xbe.toByte(), 0xec.toByte(), 0x59, 0x29,
        0xb4.toByte(), 0x12, 0x6b, 0x55, 0x3a, 0x8c.toByte(), 0x86.toByte(), 0x73, 0xa9.toByte(), 0x6c,
        0x74, 0xa2.toByte(), 0x18, 0x59, 0xe9.toByte()
    )

    private val payload: ByteArray = byteArrayOf(
        0x50, 0x4d, 0x53, 0x53, 0x20, 0x6b, 0x69, 0x6c, 0x6c, 0x20,
        0x73, 0x77, 0x69, 0x74, 0x63, 0x68, 0x20, 0x70, 0x61, 0x79,
        0x6c, 0x6f, 0x61, 0x64, 0x20, 0x76, 0x31, 0x20, 0xe2.toByte(),
        0x80.toByte(), 0x94.toByte(), 0x20, 0x66, 0x69, 0x78, 0x74,
        0x75, 0x72, 0x65
    )

    private val signatureDer: ByteArray = byteArrayOf(
        0x30, 0x45, 0x02, 0x21, 0x00, 0xd8.toByte(), 0xcb.toByte(), 0x47,
        0xfb.toByte(), 0xfd.toByte(), 0x5e, 0xba.toByte(), 0xbc.toByte(),
        0xdd.toByte(), 0xfc.toByte(), 0xb1.toByte(), 0x10, 0x82.toByte(),
        0x10, 0x4c, 0x4c, 0xe9.toByte(), 0x18, 0xea.toByte(), 0x63,
        0xf3.toByte(), 0x6c, 0x7a, 0x6d, 0xae.toByte(), 0xec.toByte(),
        0x04, 0xd8.toByte(), 0x4a, 0x3e, 0x4c, 0x1b, 0x02, 0x20,
        0x49, 0x8e.toByte(), 0xe6.toByte(), 0x29, 0x28, 0xa4.toByte(),
        0xab.toByte(), 0xd0.toByte(), 0xdd.toByte(), 0x36, 0xfc.toByte(),
        0x97.toByte(), 0x26, 0xb4.toByte(), 0x25, 0x6c, 0x5b, 0x32,
        0xbd.toByte(), 0x32, 0xbb.toByte(), 0xe8.toByte(), 0xcd.toByte(),
        0x0b, 0xac.toByte(), 0xf7.toByte(), 0x92.toByte(), 0x4f, 0xe8.toByte(),
        0x0e, 0xcc.toByte(), 0x07
    )

    private val wrongPubkeyDer: ByteArray = byteArrayOf(
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a.toByte(), 0x86.toByte(), 0x48, 0xce.toByte(),
        0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a.toByte(), 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d,
        0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x5f, 0x0d, 0xdf.toByte(),
        0xff.toByte(), 0xaa.toByte(), 0x8d.toByte(), 0x54, 0xfd.toByte(), 0xa2.toByte(), 0xef.toByte(),
        0xd6.toByte(), 0x7e, 0x58, 0x33, 0x0a, 0x6e, 0xd8.toByte(), 0x42, 0x92.toByte(),
        0xb1.toByte(), 0x39, 0x47, 0x17, 0x04, 0x56, 0x74, 0x6d, 0x74,
        0x56, 0x2f, 0x18, 0xb4.toByte(), 0x31, 0xe3.toByte(), 0x0c, 0x84.toByte(),
        0xdc.toByte(), 0x85.toByte(), 0xff.toByte(), 0x5e, 0x81.toByte(), 0x29,
        0xbe.toByte(), 0xfd.toByte(), 0xd7.toByte(), 0x47, 0x8a.toByte(), 0xb0.toByte(),
        0xdb.toByte(), 0x0e, 0xb5.toByte(), 0x18, 0xfd.toByte(), 0x62, 0x1b,
        0x7a, 0x60, 0x36, 0x1c, 0x08, 0xca.toByte(), 0x4b, 0x44, 0x5e
    )

    private val wrongKeySignatureDer: ByteArray = byteArrayOf(
        0x30, 0x46, 0x02, 0x21, 0x00, 0xf5.toByte(), 0x7a, 0xef.toByte(),
        0x4a, 0xa4.toByte(), 0xa7.toByte(), 0x69, 0x8a.toByte(), 0x80.toByte(),
        0xc1.toByte(), 0x3d, 0x5e, 0x52, 0xce.toByte(), 0xcb.toByte(),
        0x0b, 0x65, 0x0b, 0xe2.toByte(), 0x02, 0xc4.toByte(), 0xe6.toByte(),
        0x39, 0x66, 0x22, 0xbb.toByte(), 0xf8.toByte(), 0xfc.toByte(),
        0x36, 0xa9.toByte(), 0xe1.toByte(), 0x5f, 0x02, 0x21, 0x00,
        0xbd.toByte(), 0x44, 0xd4.toByte(), 0x8b.toByte(), 0xa9.toByte(),
        0x67, 0x3f, 0xce.toByte(), 0xa8.toByte(), 0xe8.toByte(), 0x22,
        0x07, 0x89.toByte(), 0xcb.toByte(), 0x09, 0xba.toByte(), 0xe9.toByte(),
        0xf9.toByte(), 0xd0.toByte(), 0x53, 0x8b.toByte(), 0xa4.toByte(),
        0x01, 0x75, 0xdc.toByte(), 0x1b, 0xb7.toByte(), 0xa8.toByte(),
        0xf9.toByte(), 0x40, 0x80.toByte(), 0x81.toByte()
    )

    // ---------------------------------------------------------------------
    // Always-runnable sanity: smoke test + pubkey-hash exposure.
    // ---------------------------------------------------------------------

    @Test
    fun ping_returnsMagic() {
        assertEquals(42, PMSSNative.ping())
    }

    @Test
    fun expectedPubkeySha256_isThirtyTwoBytes() {
        val hash = PMSSNative.expectedPubkeySha256()
        assertEquals(32, hash.size)
    }

    // ---------------------------------------------------------------------
    // Negative paths — run regardless of placeholder vs patched build.
    // ---------------------------------------------------------------------

    @Test
    fun tamperedPayload_returnsFalse() {
        val tampered = payload.copyOf()
        tampered[0] = (tampered[0].toInt() xor 0x01).toByte()
        assertFalse(PMSSNative.verifyKillSwitchSig(pubkeyDer, tampered, signatureDer))
    }

    @Test
    fun tamperedSignature_returnsFalse() {
        val tampered = signatureDer.copyOf()
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 0x01).toByte()
        assertFalse(PMSSNative.verifyKillSwitchSig(pubkeyDer, payload, tampered))
    }

    @Test
    fun wrongPubkey_validSigWithWrongKey_returnsFalse() {
        // Signature is valid for `wrongPubkeyDer` but we pass
        // `pubkeyDer` — the verifier must reject, either because the
        // pubkey hash cross-check trips (when patched to the real key)
        // or because mbedtls_pk_verify rejects the signature against
        // the fixture pubkey.
        assertFalse(PMSSNative.verifyKillSwitchSig(pubkeyDer, payload, wrongKeySignatureDer))
    }

    @Test
    fun wrongPubkey_passedDirectly_returnsFalse() {
        // Passing the wrong pubkey even with its own (valid) signature
        // must still fail: when the placeholder is present nothing
        // verifies; when patched, the pubkey-hash cross-check catches
        // the substitution.
        assertFalse(PMSSNative.verifyKillSwitchSig(wrongPubkeyDer, payload, wrongKeySignatureDer))
    }

    @Test
    fun emptyInputs_returnFalse() {
        assertFalse(PMSSNative.verifyKillSwitchSig(ByteArray(0), payload, signatureDer))
        assertFalse(PMSSNative.verifyKillSwitchSig(pubkeyDer, ByteArray(0), signatureDer))
        assertFalse(PMSSNative.verifyKillSwitchSig(pubkeyDer, payload, ByteArray(0)))
    }

    // ---------------------------------------------------------------------
    // Happy path — only runs after a tenant build substitutes the real
    // EXPECTED_PUBKEY_SHA256 into pmss_ks_verify.c. Self-skips otherwise.
    // ---------------------------------------------------------------------

    @Test
    fun happyPath_validSignature_returnsTrue() {
        val baked = PMSSNative.expectedPubkeySha256()
        val fixtureHash = MessageDigest.getInstance("SHA-256").digest(pubkeyDer)
        assumeTrue(
            "Skipping happy-path: native EXPECTED_PUBKEY_SHA256 is either " +
                "placeholder or not for this test fixture.",
            MessageDigest.isEqual(baked, fixtureHash)
        )
        assertTrue(PMSSNative.verifyKillSwitchSig(pubkeyDer, payload, signatureDer))
    }
}

/*
 * JVM unit-test placeholder (intentionally not a live test):
 *
 *   @Test fun verify_onJvm_throwsUnsatisfiedLinkError() { ... }
 *
 * Skipped because `libpmss_core.so` is an Android-only artifact. The
 * class initializer of PMSSNative would abort on a host JVM.
 */
