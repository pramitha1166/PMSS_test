/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.util

import android.util.Base64

/**
 * Lightweight string obfuscation utility that prevents detection strings
 * from appearing as plaintext in decompiled APKs.
 *
 * This does NOT provide cryptographic security — its purpose is to defeat
 * static analysis tools (`strings`, `grep`, jadx string search) that an
 * attacker would use to locate detection logic by searching for paths like
 * "/data/adb/magisk" or package names like "com.topjohnwu.magisk".
 *
 * ## How It Works
 *
 * Strings are XOR-encoded with a position-dependent key derived from a
 * multi-byte seed. The [enc] method encodes strings at development time;
 * [dec] decodes them at runtime.
 *
 * For string lists (the common case in detectors), [encList] packs
 * multiple strings into a single Base64 blob using null-byte separation
 * and XOR encoding. [decList] reverses this at runtime.
 *
 * ## Usage
 *
 * ```kotlin
 * // Generate encoded blob (development time / unit test):
 * val blob = StringObfuscator.encList(listOf("/data/adb/magisk", "/sbin/.magisk"))
 * // blob = "Qk9C..." (single Base64 string)
 *
 * // Decode at runtime:
 * private val MAGISK_PATHS by lazy { StringObfuscator.decList("Qk9C...") }
 * ```
 *
 * ## Thread Safety
 *
 * All methods are pure functions and safe to call from any thread.
 */
object StringObfuscator {

    /** Multi-byte XOR seed. */
    private val S = intArrayOf(0x4B, 0x6F, 0x72, 0x61, 0x58, 0x39, 0x7E, 0x21)

    /**
     * Encodes a single plaintext string into an XOR-obfuscated IntArray.
     */
    fun enc(plain: String): IntArray {
        return IntArray(plain.length) { i ->
            plain[i].code xor k(i)
        }
    }

    /**
     * Decodes an XOR-obfuscated IntArray back to the original string.
     */
    fun dec(encoded: IntArray): String {
        return String(CharArray(encoded.size) { i ->
            (encoded[i] xor k(i)).toChar()
        })
    }

    /**
     * Packs and encodes a list of strings into a single Base64 blob.
     *
     * The strings are joined with null bytes, XOR-encoded, then
     * Base64-encoded. This produces a single opaque constant that
     * replaces an entire `listOf(...)` of plaintext strings.
     *
     * @param strings The plaintext strings to encode.
     * @return A Base64-encoded blob.
     */
    fun encList(strings: List<String>): String {
        val joined = strings.joinToString("\u0000")
        val xored = ByteArray(joined.length) { i ->
            (joined[i].code xor k(i)).toByte()
        }
        return Base64.encodeToString(xored, Base64.NO_WRAP)
    }

    /**
     * Decodes a Base64 blob back into a list of strings.
     *
     * @param blob The Base64-encoded blob produced by [encList].
     * @return The original list of plaintext strings.
     */
    fun decList(blob: String): List<String> {
        val xored = Base64.decode(blob, Base64.NO_WRAP)
        val chars = CharArray(xored.size) { i ->
            ((xored[i].toInt() and 0xFF) xor k(i)).toChar()
        }
        return String(chars).split('\u0000')
    }

    /**
     * Encodes a single string into a Base64 blob.
     */
    fun encStr(plain: String): String {
        val xored = ByteArray(plain.length) { i ->
            (plain[i].code xor k(i)).toByte()
        }
        return Base64.encodeToString(xored, Base64.NO_WRAP)
    }

    /**
     * Decodes a single Base64-encoded string.
     */
    fun decStr(blob: String): String {
        val xored = Base64.decode(blob, Base64.NO_WRAP)
        return String(CharArray(xored.size) { i ->
            ((xored[i].toInt() and 0xFF) xor k(i)).toChar()
        })
    }

    /** Derives the XOR key byte for a given position (always 0..255). */
    private fun k(index: Int): Int {
        return (S[index % S.size] xor (index * 0x1B + 0x47)) and 0xFF
    }
}
