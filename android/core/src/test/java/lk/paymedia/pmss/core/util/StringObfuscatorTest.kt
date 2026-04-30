/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.util

import android.util.Base64
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockkStatic
import io.mockk.unmockkStatic
import org.junit.After
import org.junit.Before
import org.junit.Test

class StringObfuscatorTest {

    @Before
    fun setUp() {
        // Mock android.util.Base64 for unit tests
        mockkStatic(Base64::class)
        every { Base64.encodeToString(any<ByteArray>(), any()) } answers {
            java.util.Base64.getEncoder().encodeToString(firstArg())
        }
        every { Base64.decode(any<String>(), any()) } answers {
            java.util.Base64.getDecoder().decode(firstArg<String>())
        }
    }

    @After
    fun tearDown() {
        unmockkStatic(Base64::class)
    }

    @Test
    fun `enc then dec returns original string`() {
        val original = "/data/adb/magisk"
        val encoded = StringObfuscator.enc(original)
        val decoded = StringObfuscator.dec(encoded)
        assertThat(decoded).isEqualTo(original)
    }

    @Test
    fun `encoded bytes differ from plaintext bytes`() {
        val original = "/data/adb/magisk"
        val encoded = StringObfuscator.enc(original)
        val plainCodePoints = original.map { it.code }
        val diffCount = encoded.zip(plainCodePoints).count { (enc, plain) -> enc != plain }
        assertThat(diffCount).isGreaterThan(original.length / 2)
    }

    @Test
    fun `encList then decList returns original list`() {
        val originals = listOf(
            "com.topjohnwu.magisk",
            "/sbin/.magisk",
            "/system/bin/su",
            "de.robv.android.xposed.XposedBridge"
        )
        val blob = StringObfuscator.encList(originals)
        val decoded = StringObfuscator.decList(blob)
        assertThat(decoded).isEqualTo(originals)
    }

    @Test
    fun `encStr then decStr returns original string`() {
        val original = "com.topjohnwu.magisk"
        val blob = StringObfuscator.encStr(original)
        assertThat(StringObfuscator.decStr(blob)).isEqualTo(original)
    }

    @Test
    fun `empty string encodes and decodes correctly`() {
        val encoded = StringObfuscator.enc("")
        assertThat(encoded).isEmpty()
        assertThat(StringObfuscator.dec(encoded)).isEmpty()
    }

    @Test
    fun `special characters survive round trip`() {
        val original = "com.saurik.substrate.MS\$MethodPointer"
        val encoded = StringObfuscator.enc(original)
        assertThat(StringObfuscator.dec(encoded)).isEqualTo(original)
    }

    @Test
    fun `single item list round trips`() {
        val list = listOf("/system/bin/su")
        val blob = StringObfuscator.encList(list)
        assertThat(StringObfuscator.decList(blob)).isEqualTo(list)
    }

    @Test
    fun `large list round trips`() {
        val list = (1..50).map { "/path/to/file_$it" }
        val blob = StringObfuscator.encList(list)
        assertThat(StringObfuscator.decList(blob)).isEqualTo(list)
    }
}
