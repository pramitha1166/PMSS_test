/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.ratshield.detection

import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import lk.paymedia.pmss.ratshield.db.RATSignature
import lk.paymedia.pmss.ratshield.db.RATSignatureDatabase
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [KnownRATDetector].
 *
 * These tests verify that the detector correctly queries the signature
 * database and constructs detection results. Android PackageManager
 * interactions are mocked since unit tests run on the JVM.
 */
class KnownRATDetectorTest {

    private lateinit var signatureDatabase: RATSignatureDatabase
    private lateinit var detector: KnownRATDetector

    private val spyNoteSignature = RATSignature(
        familyName = "SpyNote",
        packagePatterns = listOf("com.spynote.*"),
        certHashes = listOf("abc123"),
        detectionVectors = listOf("accessibility_abuse"),
        severity = "critical"
    )

    private val androRATSignature = RATSignature(
        familyName = "AndroRAT",
        packagePatterns = listOf("org.androrat.*"),
        certHashes = emptyList(),
        detectionVectors = listOf("c2_tcp"),
        severity = "critical"
    )

    @Before
    fun setUp() {
        signatureDatabase = mockk()
        detector = KnownRATDetector(signatureDatabase)
    }

    // ── checkPackage ─────────────────────────────────────────────────

    @Test
    fun `checkPackage returns signature for known RAT package`() {
        every { signatureDatabase.isKnownRAT("com.spynote.client", null) } returns spyNoteSignature

        val result = detector.checkPackage("com.spynote.client")
        assertThat(result).isNotNull()
        assertThat(result!!.familyName).isEqualTo("SpyNote")
    }

    @Test
    fun `checkPackage returns signature for matching cert hash`() {
        every { signatureDatabase.isKnownRAT("com.unknown.app", "abc123") } returns spyNoteSignature

        val result = detector.checkPackage("com.unknown.app", "abc123")
        assertThat(result).isNotNull()
        assertThat(result!!.familyName).isEqualTo("SpyNote")
    }

    @Test
    fun `checkPackage returns null for legitimate package`() {
        every { signatureDatabase.isKnownRAT("com.legitimate.app", null) } returns null

        val result = detector.checkPackage("com.legitimate.app")
        assertThat(result).isNull()
    }

    @Test
    fun `checkPackage returns null for unknown cert hash`() {
        every { signatureDatabase.isKnownRAT("com.unknown.app", "unknownhash") } returns null

        val result = detector.checkPackage("com.unknown.app", "unknownhash")
        assertThat(result).isNull()
    }

    @Test
    fun `checkPackage passes both package name and cert hash to database`() {
        every {
            signatureDatabase.isKnownRAT("org.androrat.server", "def456")
        } returns androRATSignature

        val result = detector.checkPackage("org.androrat.server", "def456")
        assertThat(result).isNotNull()
        assertThat(result!!.familyName).isEqualTo("AndroRAT")
    }

    // ── KnownRATDetectionResult ──────────────────────────────────────

    @Test
    fun `CLEAN result has detected false and empty matches`() {
        val clean = KnownRATDetectionResult.CLEAN
        assertThat(clean.detected).isFalse()
        assertThat(clean.matches).isEmpty()
    }

    @Test
    fun `detection result with matches has detected true`() {
        val result = KnownRATDetectionResult(
            detected = true,
            matches = listOf(
                RATMatch(
                    packageName = "com.spynote.client",
                    ratFamilyName = "SpyNote",
                    matchType = "package_pattern"
                )
            )
        )
        assertThat(result.detected).isTrue()
        assertThat(result.matches).hasSize(1)
        assertThat(result.matches[0].ratFamilyName).isEqualTo("SpyNote")
    }

    // ── RATMatch ─────────────────────────────────────────────────────

    @Test
    fun `RATMatch contains correct match type for package pattern`() {
        val match = RATMatch(
            packageName = "com.spynote.client",
            ratFamilyName = "SpyNote",
            matchType = "package_pattern"
        )
        assertThat(match.matchType).isEqualTo("package_pattern")
    }

    @Test
    fun `RATMatch contains correct match type for cert hash`() {
        val match = RATMatch(
            packageName = "com.unknown.app",
            ratFamilyName = "SpyNote",
            matchType = "cert_hash"
        )
        assertThat(match.matchType).isEqualTo("cert_hash")
    }

    @Test
    fun `RATMatch contains correct match type for combined`() {
        val match = RATMatch(
            packageName = "com.spynote.client",
            ratFamilyName = "SpyNote",
            matchType = "combined"
        )
        assertThat(match.matchType).isEqualTo("combined")
    }
}
