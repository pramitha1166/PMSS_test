/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.overlayshield.detection

import android.content.ContentResolver
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.provider.Settings
import android.view.inputmethod.InputMethodInfo
import android.view.inputmethod.InputMethodManager
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.unmockkAll
import org.junit.After
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [KeyboardDetector].
 *
 * Tests IME enumeration, system keyboard classification, trusted
 * package handling, and current keyboard trust assessment.
 */
class KeyboardDetectorTest {

    private lateinit var context: Context
    private lateinit var inputMethodManager: InputMethodManager
    private lateinit var packageManager: PackageManager
    private lateinit var contentResolver: ContentResolver

    private val trustedPackages = setOf(
        "com.google.android.inputmethod.latin",
        "com.samsung.android.honeyboard"
    )

    @Before
    fun setUp() {
        packageManager = mockk(relaxed = true)
        inputMethodManager = mockk(relaxed = true)
        contentResolver = mockk(relaxed = true)
        context = mockk(relaxed = true) {
            every { getSystemService(Context.INPUT_METHOD_SERVICE) } returns inputMethodManager
            every { this@mockk.packageManager } returns this@KeyboardDetectorTest.packageManager
            every { this@mockk.contentResolver } returns this@KeyboardDetectorTest.contentResolver
        }
        mockkStatic(Settings.Secure::class)
        every { Settings.Secure.getString(any(), any()) } returns null
    }

    @After
    fun tearDown() {
        unmockkAll()
    }

    private fun createDetector(trusted: Set<String> = trustedPackages): KeyboardDetector {
        return KeyboardDetector(context, trusted)
    }

    private fun createIMEInfo(
        packageName: String,
        serviceId: String,
        isSystem: Boolean = false
    ): InputMethodInfo {
        val appInfo = ApplicationInfo().apply {
            flags = if (isSystem) ApplicationInfo.FLAG_SYSTEM else 0
        }

        every {
            this@KeyboardDetectorTest.packageManager.getApplicationInfo(packageName, 0)
        } returns appInfo

        return mockk<InputMethodInfo>(relaxed = true) {
            every { this@mockk.packageName } returns packageName
            every { this@mockk.id } returns serviceId
            every { this@mockk.loadLabel(any()) } returns packageName
        }
    }

    @Test
    fun `detect returns empty result when all keyboards are system`() {
        val detector = createDetector()

        val systemIME = createIMEInfo(
            packageName = "com.android.inputmethod.latin",
            serviceId = "com.android.inputmethod.latin/.LatinIME",
            isSystem = true
        )

        every { inputMethodManager.enabledInputMethodList } returns listOf(systemIME)

        val result = detector.detect()

        assertThat(result.detectedIMEs).isEmpty()
        assertThat(result.hasNonSystemKeyboard).isFalse()
        assertThat(result.currentIMEIsTrusted).isTrue()
    }

    @Test
    fun `detect skips trusted keyboard packages`() {
        val detector = createDetector()

        val trustedIME = createIMEInfo(
            packageName = "com.google.android.inputmethod.latin",
            serviceId = "com.google.android.inputmethod.latin/.LatinIME",
            isSystem = false
        )

        every { inputMethodManager.enabledInputMethodList } returns listOf(trustedIME)

        val result = detector.detect()

        assertThat(result.detectedIMEs).isEmpty()
        assertThat(result.hasNonSystemKeyboard).isFalse()
    }

    @Test
    fun `detect identifies non-system non-trusted keyboard`() {
        val detector = createDetector()

        val thirdPartyIME = createIMEInfo(
            packageName = "com.suspicious.keyboard",
            serviceId = "com.suspicious.keyboard/.KeyboardService",
            isSystem = false
        )

        every { inputMethodManager.enabledInputMethodList } returns listOf(thirdPartyIME)

        val result = detector.detect()

        assertThat(result.detectedIMEs).hasSize(1)
        assertThat(result.detectedIMEs[0].packageName).isEqualTo("com.suspicious.keyboard")
        assertThat(result.hasNonSystemKeyboard).isTrue()
    }

    @Test
    fun `detect marks currently active non-trusted keyboard`() {
        val detector = createDetector()

        val thirdPartyIME = createIMEInfo(
            packageName = "com.suspicious.keyboard",
            serviceId = "com.suspicious.keyboard/.KeyboardService",
            isSystem = false
        )

        every { inputMethodManager.enabledInputMethodList } returns listOf(thirdPartyIME)
        every {
            android.provider.Settings.Secure.getString(contentResolver, "default_input_method")
        } returns "com.suspicious.keyboard/.KeyboardService"

        val result = detector.detect()

        assertThat(result.currentIMEIsTrusted).isFalse()
        assertThat(result.detectedIMEs[0].isCurrentlyActive).isTrue()
    }

    @Test
    fun `detect handles multiple keyboards correctly`() {
        val detector = createDetector()

        val systemIME = createIMEInfo(
            "com.android.inputmethod.latin",
            "com.android.inputmethod.latin/.LatinIME",
            isSystem = true
        )
        val trustedIME = createIMEInfo(
            "com.google.android.inputmethod.latin",
            "com.google.android.inputmethod.latin/.LatinIME",
            isSystem = false
        )
        val thirdPartyIME1 = createIMEInfo(
            "com.third.keyboard1",
            "com.third.keyboard1/.KBService",
            isSystem = false
        )
        val thirdPartyIME2 = createIMEInfo(
            "com.third.keyboard2",
            "com.third.keyboard2/.KBService",
            isSystem = false
        )

        every { inputMethodManager.enabledInputMethodList } returns listOf(
            systemIME, trustedIME, thirdPartyIME1, thirdPartyIME2
        )

        val result = detector.detect()

        assertThat(result.detectedIMEs).hasSize(2)
        assertThat(result.detectedIMEs.map { it.packageName }).containsExactly(
            "com.third.keyboard1",
            "com.third.keyboard2"
        )
    }

    @Test
    fun `detect returns empty result when no IMEs enabled`() {
        val detector = createDetector()

        every { inputMethodManager.enabledInputMethodList } returns emptyList()

        val result = detector.detect()

        assertThat(result.detectedIMEs).isEmpty()
        assertThat(result.hasNonSystemKeyboard).isFalse()
    }

    @Test
    fun `detect handles null input method manager gracefully`() {
        val contextNoIMM = mockk<Context>(relaxed = true) {
            every { getSystemService(Context.INPUT_METHOD_SERVICE) } returns null
            every { this@mockk.packageManager } returns this@KeyboardDetectorTest.packageManager
            every { this@mockk.contentResolver } returns this@KeyboardDetectorTest.contentResolver
        }
        val detector = KeyboardDetector(contextNoIMM, trustedPackages)

        val result = detector.detect()

        assertThat(result.detectedIMEs).isEmpty()
        assertThat(result.hasNonSystemKeyboard).isFalse()
    }

    @Test
    fun `isSystemKeyboard identifies system keyboard`() {
        val detector = createDetector()

        val systemIME = createIMEInfo(
            "com.android.inputmethod.latin",
            "com.android.inputmethod.latin/.LatinIME",
            isSystem = true
        )

        val result = detector.isSystemKeyboard(systemIME)

        assertThat(result).isTrue()
    }

    @Test
    fun `isSystemKeyboard identifies non-system keyboard`() {
        val detector = createDetector()

        val thirdPartyIME = createIMEInfo(
            "com.third.keyboard",
            "com.third.keyboard/.KBService",
            isSystem = false
        )

        val result = detector.isSystemKeyboard(thirdPartyIME)

        assertThat(result).isFalse()
    }

    @Test
    fun `isSystemKeyboard handles missing package gracefully`() {
        val detector = createDetector()

        val imeInfo = mockk<InputMethodInfo>(relaxed = true) {
            every { packageName } returns "com.nonexistent.ime"
        }

        every {
            packageManager.getApplicationInfo("com.nonexistent.ime", 0)
        } throws PackageManager.NameNotFoundException("not found")

        val result = detector.isSystemKeyboard(imeInfo)

        assertThat(result).isFalse()
    }

    @Test
    fun `isCurrentKeyboardUntrusted returns false when current is system`() {
        val detector = createDetector()

        val systemIME = createIMEInfo(
            "com.android.inputmethod.latin",
            "com.android.inputmethod.latin/.LatinIME",
            isSystem = true
        )

        every { inputMethodManager.enabledInputMethodList } returns listOf(systemIME)
        every {
            android.provider.Settings.Secure.getString(contentResolver, "default_input_method")
        } returns "com.android.inputmethod.latin/.LatinIME"

        val result = detector.isCurrentKeyboardUntrusted()

        assertThat(result).isFalse()
    }

    @Test
    fun `isCurrentKeyboardUntrusted returns false when current is trusted`() {
        val detector = createDetector()

        val trustedIME = createIMEInfo(
            "com.google.android.inputmethod.latin",
            "com.google.android.inputmethod.latin/.LatinIME",
            isSystem = false
        )

        every { inputMethodManager.enabledInputMethodList } returns listOf(trustedIME)
        every {
            android.provider.Settings.Secure.getString(contentResolver, "default_input_method")
        } returns "com.google.android.inputmethod.latin/.LatinIME"

        val result = detector.isCurrentKeyboardUntrusted()

        assertThat(result).isFalse()
    }

    @Test
    fun `getEnabledInputMethods returns list from InputMethodManager`() {
        val detector = createDetector()

        val ime1 = createIMEInfo("pkg1", "pkg1/.IME", isSystem = true)
        val ime2 = createIMEInfo("pkg2", "pkg2/.IME", isSystem = false)

        every { inputMethodManager.enabledInputMethodList } returns listOf(ime1, ime2)

        val result = detector.getEnabledInputMethods()

        assertThat(result).hasSize(2)
    }

    @Test
    fun `detect result contains correct current IME id`() {
        val detector = createDetector()

        every { inputMethodManager.enabledInputMethodList } returns emptyList()
        every {
            android.provider.Settings.Secure.getString(contentResolver, "default_input_method")
        } returns "com.some.keyboard/.IMEService"

        val result = detector.detect()

        assertThat(result.currentIMEId).isEqualTo("com.some.keyboard/.IMEService")
    }
}
