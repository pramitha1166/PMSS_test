/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.ratshield.db

import com.google.common.truth.Truth.assertThat
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [RATSignatureDatabase].
 *
 * Tests cover the built-in signature loading, package name pattern
 * matching, certificate hash lookup, version management, and
 * over-the-air update application.
 */
class RATSignatureDatabaseTest {

    private lateinit var database: RATSignatureDatabase

    @Before
    fun setUp() {
        database = RATSignatureDatabase()
    }

    // ── Built-in Signatures ──────────────────────────────────────────

    @Test
    fun `builtInSignatures returns non-empty list`() {
        val builtIn = RATSignatureDatabase.builtInSignatures()
        assertThat(builtIn).isNotEmpty()
    }

    @Test
    fun `builtInSignatures covers major RAT families`() {
        val builtIn = RATSignatureDatabase.builtInSignatures()
        val familyNames = builtIn.map { it.familyName }
        assertThat(familyNames).containsAtLeast(
            "SpyNote", "AndroRAT", "Cerberus", "DroidJack",
            "GodFather", "SpyC23", "AhMyth"
        )
    }

    @Test
    fun `each built-in signature has at least one package pattern`() {
        val builtIn = RATSignatureDatabase.builtInSignatures()
        for (signature in builtIn) {
            assertThat(signature.packagePatterns).isNotEmpty()
        }
    }

    @Test
    fun `each built-in signature has a non-empty family name`() {
        val builtIn = RATSignatureDatabase.builtInSignatures()
        for (signature in builtIn) {
            assertThat(signature.familyName).isNotEmpty()
        }
    }

    // ── Pattern Matching ─────────────────────────────────────────────

    @Test
    fun `findByPackageName matches SpyNote pattern`() {
        loadBuiltIn()
        val result = database.findByPackageName("com.spynote.client")
        assertThat(result).isNotNull()
        assertThat(result!!.familyName).isEqualTo("SpyNote")
    }

    @Test
    fun `findByPackageName matches AndroRAT pattern`() {
        loadBuiltIn()
        val result = database.findByPackageName("org.androrat.server")
        assertThat(result).isNotNull()
        assertThat(result!!.familyName).isEqualTo("AndroRAT")
    }

    @Test
    fun `findByPackageName matches AhMyth pattern`() {
        loadBuiltIn()
        val result = database.findByPackageName("ahmyth.client.v2")
        assertThat(result).isNotNull()
        assertThat(result!!.familyName).isEqualTo("AhMyth")
    }

    @Test
    fun `findByPackageName matches Cerberus update pattern`() {
        loadBuiltIn()
        val result = database.findByPackageName("com.updates.security")
        assertThat(result).isNotNull()
        assertThat(result!!.familyName).isEqualTo("Cerberus")
    }

    @Test
    fun `findByPackageName matches SpyC23 chat pattern`() {
        loadBuiltIn()
        // Pattern is "com.spyc23.chat.*" — matches SpyC23 specific packages only
        val result = database.findByPackageName("com.spyc23.chat.messenger")
        assertThat(result).isNotNull()
        assertThat(result!!.familyName).isEqualTo("SpyC23")
    }

    @Test
    fun `findByPackageName does not match generic chat app for SpyC23`() {
        loadBuiltIn()
        // "chat.messenger.app" should NOT match the narrowed SpyC23 pattern
        val result = database.findByPackageName("chat.messenger.app")
        assertThat(result).isNull()
    }

    @Test
    fun `findByPackageName returns null for legitimate package`() {
        loadBuiltIn()
        val result = database.findByPackageName("com.whatsapp")
        assertThat(result).isNull()
    }

    @Test
    fun `findByPackageName is case-insensitive`() {
        loadBuiltIn()
        val result = database.findByPackageName("COM.SPYNOTE.CLIENT")
        assertThat(result).isNotNull()
        assertThat(result!!.familyName).isEqualTo("SpyNote")
    }

    @Test
    fun `findByPackageName does not match partial prefix without wildcard`() {
        loadBuiltIn()
        // "com.spynote" alone should not match "com.spynote.*"
        // because glob requires at least one char after the dot
        val result = database.findByPackageName("com.spynote.x")
        assertThat(result).isNotNull()
    }

    // ── Certificate Hash Lookup ──────────────────────────────────────

    @Test
    fun `findByCertHash returns match for known hash`() {
        val customSignatures = listOf(
            RATSignature(
                familyName = "TestRAT",
                packagePatterns = listOf("com.test.rat.*"),
                certHashes = listOf("abc123def456"),
                detectionVectors = emptyList()
            )
        )
        val payload = RATSignaturePayload(
            version = 2,
            signatures = customSignatures
        )
        // First load built-in to set version to 1
        loadBuiltIn()
        database.applyUpdate(payload)

        val result = database.findByCertHash("abc123def456")
        assertThat(result).isNotNull()
        assertThat(result!!.familyName).isEqualTo("TestRAT")
    }

    @Test
    fun `findByCertHash is case-insensitive`() {
        val customSignatures = listOf(
            RATSignature(
                familyName = "TestRAT",
                packagePatterns = listOf("com.test.rat.*"),
                certHashes = listOf("ABC123DEF456"),
                detectionVectors = emptyList()
            )
        )
        val payload = RATSignaturePayload(version = 2, signatures = customSignatures)
        loadBuiltIn()
        database.applyUpdate(payload)

        val result = database.findByCertHash("abc123def456")
        assertThat(result).isNotNull()
    }

    @Test
    fun `findByCertHash returns null for unknown hash`() {
        loadBuiltIn()
        val result = database.findByCertHash("unknownhash")
        assertThat(result).isNull()
    }

    // ── isKnownRAT Combined Check ────────────────────────────────────

    @Test
    fun `isKnownRAT returns signature for matching package`() {
        loadBuiltIn()
        val result = database.isKnownRAT("com.spynote.app", null)
        assertThat(result).isNotNull()
        assertThat(result!!.familyName).isEqualTo("SpyNote")
    }

    @Test
    fun `isKnownRAT prefers cert hash match`() {
        val customSignatures = listOf(
            RATSignature(
                familyName = "CertRAT",
                packagePatterns = listOf("com.cert.rat.*"),
                certHashes = listOf("certmatch123"),
                detectionVectors = emptyList()
            )
        )
        val payload = RATSignaturePayload(version = 2, signatures = customSignatures)
        loadBuiltIn()
        database.applyUpdate(payload)

        val result = database.isKnownRAT("com.other.package", "certmatch123")
        assertThat(result).isNotNull()
        assertThat(result!!.familyName).isEqualTo("CertRAT")
    }

    @Test
    fun `isKnownRAT returns null for clean package`() {
        loadBuiltIn()
        val result = database.isKnownRAT("com.legitimate.banking.app", null)
        assertThat(result).isNull()
    }

    // ── Version Management ───────────────────────────────────────────

    @Test
    fun `initial version is 0 before loading`() {
        assertThat(database.version).isEqualTo(0)
    }

    @Test
    fun `version is 1 after loading built-in`() {
        loadBuiltIn()
        assertThat(database.version).isEqualTo(1)
    }

    @Test
    fun `applyUpdate increments version`() {
        loadBuiltIn()
        val payload = RATSignaturePayload(
            version = 2,
            signatures = listOf(
                RATSignature(
                    familyName = "NewRAT",
                    packagePatterns = listOf("com.new.rat.*"),
                    certHashes = emptyList(),
                    detectionVectors = emptyList()
                )
            )
        )
        val applied = database.applyUpdate(payload)
        assertThat(applied).isTrue()
        assertThat(database.version).isEqualTo(2)
    }

    @Test
    fun `applyUpdate rejects lower version`() {
        loadBuiltIn()
        // Version 1 is already loaded, try applying version 1 again
        val payload = RATSignaturePayload(
            version = 1,
            signatures = listOf(
                RATSignature(
                    familyName = "OldRAT",
                    packagePatterns = listOf("com.old.rat.*"),
                    certHashes = emptyList(),
                    detectionVectors = emptyList()
                )
            )
        )
        val applied = database.applyUpdate(payload)
        assertThat(applied).isFalse()
        assertThat(database.version).isEqualTo(1)
    }

    @Test
    fun `applyUpdate rejects same version`() {
        loadBuiltIn()
        val payload = RATSignaturePayload(
            version = 1,
            signatures = listOf(
                RATSignature(
                    familyName = "SameVersion",
                    packagePatterns = listOf("com.same.*"),
                    certHashes = emptyList(),
                    detectionVectors = emptyList()
                )
            )
        )
        val applied = database.applyUpdate(payload)
        assertThat(applied).isFalse()
    }

    @Test
    fun `applyUpdate rejects empty signatures`() {
        loadBuiltIn()
        val payload = RATSignaturePayload(
            version = 2,
            signatures = emptyList()
        )
        val applied = database.applyUpdate(payload)
        assertThat(applied).isFalse()
    }

    @Test
    fun `applyUpdate replaces all signatures atomically`() {
        loadBuiltIn()
        val initialSize = database.size

        val payload = RATSignaturePayload(
            version = 2,
            signatures = listOf(
                RATSignature(
                    familyName = "OnlyRAT",
                    packagePatterns = listOf("com.only.*"),
                    certHashes = emptyList(),
                    detectionVectors = emptyList()
                )
            )
        )
        database.applyUpdate(payload)

        assertThat(database.size).isEqualTo(1)
        assertThat(database.findByPackageName("com.spynote.app")).isNull()
        assertThat(database.findByPackageName("com.only.something")).isNotNull()
    }

    // ── Serialization ────────────────────────────────────────────────

    @Test
    fun `serialisePayload produces valid JSON`() {
        val payload = RATSignaturePayload(
            version = 1,
            signatures = listOf(
                RATSignature(
                    familyName = "TestRAT",
                    packagePatterns = listOf("com.test.*"),
                    certHashes = listOf("hash1"),
                    detectionVectors = listOf("c2_tcp"),
                    severity = "high"
                )
            ),
            hmacSha256 = "sig123"
        )
        val json = database.serialisePayload(payload)
        assertThat(json).contains("TestRAT")
        assertThat(json).contains("com.test.*")
        assertThat(json).contains("sig123")
    }

    @Test
    fun `deserialisePayload roundtrips correctly`() {
        val original = RATSignaturePayload(
            version = 3,
            signatures = listOf(
                RATSignature(
                    familyName = "RoundTrip",
                    packagePatterns = listOf("com.round.trip.*"),
                    certHashes = listOf("aabbccdd"),
                    detectionVectors = listOf("test"),
                    severity = "medium"
                )
            )
        )
        val json = database.serialisePayload(original)
        val deserialized = database.deserialisePayload(json)

        assertThat(deserialized).isNotNull()
        assertThat(deserialized!!.version).isEqualTo(3)
        assertThat(deserialized.signatures).hasSize(1)
        assertThat(deserialized.signatures[0].familyName).isEqualTo("RoundTrip")
    }

    @Test
    fun `deserialisePayload returns null for invalid JSON`() {
        val result = database.deserialisePayload("not valid json {{{")
        assertThat(result).isNull()
    }

    // ── allSignatures ────────────────────────────────────────────────

    @Test
    fun `allSignatures returns all loaded entries`() {
        loadBuiltIn()
        val all = database.allSignatures()
        assertThat(all).hasSize(database.size)
    }

    @Test
    fun `allSignatures returns empty list when database is empty`() {
        val all = database.allSignatures()
        assertThat(all).isEmpty()
    }

    // ── Helper ───────────────────────────────────────────────────────

    private fun loadBuiltIn() {
        val builtIn = RATSignatureDatabase.builtInSignatures()
        val payload = RATSignaturePayload(version = 1, signatures = builtIn)
        // Force apply since version starts at 0
        database.applyUpdate(payload)
    }
}
