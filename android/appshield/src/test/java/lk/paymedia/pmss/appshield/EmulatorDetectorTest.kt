/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.appshield

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorManager
import android.os.Build
import android.util.Base64
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.unmockkAll
import io.mockk.unmockkStatic
import lk.paymedia.pmss.appshield.detection.EmulatorDetectionResult
import lk.paymedia.pmss.appshield.detection.EmulatorDetector
import org.junit.After
import org.junit.Before
import org.junit.Test
import java.lang.reflect.Field

/**
 * Unit tests for [EmulatorDetector].
 *
 * Tests verify the scoring system, threshold logic, and confidence
 * calculation. Build.* fields are modified via reflection to simulate
 * different device environments.
 */
class EmulatorDetectorTest {

    private lateinit var context: Context
    private lateinit var sensorManager: SensorManager

    // Store original Build values for restoration
    private val originalFingerprint: String? = Build.FINGERPRINT
    private val originalModel: String? = Build.MODEL
    private val originalManufacturer: String? = Build.MANUFACTURER
    private val originalHardware: String? = Build.HARDWARE
    private val originalProduct: String? = Build.PRODUCT
    private val originalBoard: String? = Build.BOARD
    private val originalBrand: String? = Build.BRAND
    private val originalDevice: String? = Build.DEVICE

    @Before
    fun setUp() {
        mockkStatic(Base64::class)
        every { Base64.encodeToString(any<ByteArray>(), any()) } answers {
            java.util.Base64.getEncoder().encodeToString(firstArg())
        }
        every { Base64.decode(any<String>(), any()) } answers {
            java.util.Base64.getDecoder().decode(firstArg<String>())
        }

        context = mockk(relaxed = true)
        sensorManager = mockk(relaxed = true)
        every { context.getSystemService(Context.SENSOR_SERVICE) } returns sensorManager
    }

    @After
    fun tearDown() {
        unmockkStatic(Base64::class)
        // Restore original Build values
        setBuildField("FINGERPRINT", originalFingerprint)
        setBuildField("MODEL", originalModel)
        setBuildField("MANUFACTURER", originalManufacturer)
        setBuildField("HARDWARE", originalHardware)
        setBuildField("PRODUCT", originalProduct)
        setBuildField("BOARD", originalBoard)
        setBuildField("BRAND", originalBrand)
        setBuildField("DEVICE", originalDevice)
        unmockkAll()
    }

    @Test
    fun `EmulatorDetectionResult with score below threshold`() {
        val result = EmulatorDetectionResult(
            detected = false,
            signals = listOf("Build.MODEL contains 'emulator': Emulator"),
            score = 1,
            threshold = 4,
            confidence = 25
        )

        assertThat(result.detected).isFalse()
        assertThat(result.score).isEqualTo(1)
        assertThat(result.threshold).isEqualTo(4)
        assertThat(result.confidence).isEqualTo(25)
    }

    @Test
    fun `EmulatorDetectionResult with score at threshold`() {
        val result = EmulatorDetectionResult(
            detected = true,
            signals = listOf(
                "Build.HARDWARE contains 'goldfish': goldfish",
                "Build.MODEL contains 'emulator': Emulator"
            ),
            score = 4,
            threshold = 4,
            confidence = 100
        )

        assertThat(result.detected).isTrue()
        assertThat(result.score).isEqualTo(4)
        assertThat(result.threshold).isEqualTo(4)
        assertThat(result.confidence).isEqualTo(100)
    }

    @Test
    fun `EmulatorDetectionResult with score above threshold`() {
        val result = EmulatorDetectionResult(
            detected = true,
            signals = listOf(
                "Build.HARDWARE contains 'goldfish': goldfish",
                "Build.FINGERPRINT contains 'generic': generic/sdk_...",
                "System property ro.kernel.qemu=1"
            ),
            score = 8,
            threshold = 4,
            confidence = 100
        )

        assertThat(result.detected).isTrue()
        assertThat(result.score).isEqualTo(8)
        assertThat(result.confidence).isEqualTo(100) // Capped at 100
    }

    @Test
    fun `EmulatorDetectionResult default values are correct`() {
        val result = EmulatorDetectionResult(detected = false)

        assertThat(result.detected).isFalse()
        assertThat(result.signals).isEmpty()
        assertThat(result.score).isEqualTo(0)
        assertThat(result.threshold).isEqualTo(0)
        assertThat(result.confidence).isEqualTo(0)
    }

    @Test
    fun `detect flags goldfish hardware as emulator`() {
        // Simulate emulator hardware
        setBuildField("HARDWARE", "goldfish")
        setBuildField("FINGERPRINT", "real_device")
        setBuildField("MODEL", "Pixel 6")
        setBuildField("MANUFACTURER", "Google")
        setBuildField("PRODUCT", "raven")
        setBuildField("BOARD", "raven")
        setBuildField("BRAND", "google")
        setBuildField("DEVICE", "raven")

        // Provide sensors to avoid additional signals
        val accelerometer = mockk<Sensor>(relaxed = true)
        val gyroscope = mockk<Sensor>(relaxed = true)
        every { sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER) } returns accelerometer
        every { sensorManager.getDefaultSensor(Sensor.TYPE_GYROSCOPE) } returns gyroscope

        val result = EmulatorDetector.detect(context, threshold = 3)

        // goldfish hardware adds weight 3, which meets threshold of 3
        assertThat(result.detected).isTrue()
        assertThat(result.score).isAtLeast(3)
        assertThat(result.signals.any { it.contains("goldfish") }).isTrue()
    }

    @Test
    fun `detect flags generic fingerprint`() {
        setBuildField("FINGERPRINT", "generic/sdk_gphone_x86_64/generic:11/RSR1.210210.001/1234567:userdebug/dev-keys")
        setBuildField("HARDWARE", "real_hw")
        setBuildField("MODEL", "Pixel 6")
        setBuildField("MANUFACTURER", "Google")
        setBuildField("PRODUCT", "raven")
        setBuildField("BOARD", "raven")
        setBuildField("BRAND", "google")
        setBuildField("DEVICE", "raven")

        val accelerometer = mockk<Sensor>(relaxed = true)
        val gyroscope = mockk<Sensor>(relaxed = true)
        every { sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER) } returns accelerometer
        every { sensorManager.getDefaultSensor(Sensor.TYPE_GYROSCOPE) } returns gyroscope

        val result = EmulatorDetector.detect(context, threshold = 2)

        assertThat(result.score).isAtLeast(2) // generic fingerprint = weight 2
        assertThat(result.signals.any { it.contains("generic") }).isTrue()
    }

    @Test
    fun `detect with missing sensors adds score`() {
        setBuildField("FINGERPRINT", "real_device")
        setBuildField("HARDWARE", "real_hw")
        setBuildField("MODEL", "Pixel 6")
        setBuildField("MANUFACTURER", "Google")
        setBuildField("PRODUCT", "raven")
        setBuildField("BOARD", "raven")
        setBuildField("BRAND", "google")
        setBuildField("DEVICE", "raven")

        // No sensors available
        every { sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER) } returns null
        every { sensorManager.getDefaultSensor(Sensor.TYPE_GYROSCOPE) } returns null

        val result = EmulatorDetector.detect(context, threshold = 100)

        // Missing both sensors adds weight 2
        assertThat(result.score).isAtLeast(2)
        assertThat(result.signals.any { it.contains("sensor") }).isTrue()
    }

    @Test
    fun `detect with high threshold prevents false positives`() {
        setBuildField("FINGERPRINT", "real_device_fingerprint")
        setBuildField("HARDWARE", "real_hw")
        setBuildField("MODEL", "Pixel 6")
        setBuildField("MANUFACTURER", "Google")
        setBuildField("PRODUCT", "raven")
        setBuildField("BOARD", "raven")
        setBuildField("BRAND", "google")
        setBuildField("DEVICE", "raven")

        val accelerometer = mockk<Sensor>(relaxed = true)
        val gyroscope = mockk<Sensor>(relaxed = true)
        every { sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER) } returns accelerometer
        every { sensorManager.getDefaultSensor(Sensor.TYPE_GYROSCOPE) } returns gyroscope

        val result = EmulatorDetector.detect(context, threshold = 15)

        assertThat(result.detected).isFalse()
        assertThat(result.score).isLessThan(15)
    }

    @Test
    fun `detect confidence is calculated correctly`() {
        setBuildField("FINGERPRINT", "generic/sdk_gphone_x86_64")
        setBuildField("HARDWARE", "ranchu")
        setBuildField("MODEL", "Pixel 6")
        setBuildField("MANUFACTURER", "Google")
        setBuildField("PRODUCT", "raven")
        setBuildField("BOARD", "raven")
        setBuildField("BRAND", "google")
        setBuildField("DEVICE", "raven")

        val accelerometer = mockk<Sensor>(relaxed = true)
        val gyroscope = mockk<Sensor>(relaxed = true)
        every { sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER) } returns accelerometer
        every { sensorManager.getDefaultSensor(Sensor.TYPE_GYROSCOPE) } returns gyroscope

        val result = EmulatorDetector.detect(context, threshold = 4)

        // ranchu (3) + generic fingerprint (2) = 5, threshold 4 => 125% => capped at 100
        assertThat(result.confidence).isEqualTo(100)
    }

    @Test
    fun `detect accumulates scores from multiple signals`() {
        // Simulate a full emulator environment
        setBuildField("FINGERPRINT", "generic/sdk_gphone_x86_64/generic_x86_64:13/TE1A.220922.034/9876543:userdebug/dev-keys")
        setBuildField("HARDWARE", "ranchu")
        setBuildField("MODEL", "Android SDK built for x86_64")
        setBuildField("MANUFACTURER", "unknown")
        setBuildField("PRODUCT", "sdk_gphone_x86_64")
        setBuildField("BOARD", "unknown")
        setBuildField("BRAND", "generic_x86_64")
        setBuildField("DEVICE", "generic_x86_64")

        // No sensors
        every { sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER) } returns null
        every { sensorManager.getDefaultSensor(Sensor.TYPE_GYROSCOPE) } returns null

        val result = EmulatorDetector.detect(context, threshold = 4)

        assertThat(result.detected).isTrue()
        assertThat(result.score).isGreaterThan(4)
        assertThat(result.signals.size).isGreaterThan(1)
    }

    /**
     * Helper to set Build.* static final fields via Unsafe.
     *
     * Java 17+ blocks reflective modification of final fields.
     * sun.misc.Unsafe bypasses this restriction reliably across JVM versions.
     */
    private fun setBuildField(fieldName: String, value: String?) {
        try {
            val field: Field = Build::class.java.getDeclaredField(fieldName)

            val unsafeClass = Class.forName("sun.misc.Unsafe")
            val unsafeField = unsafeClass.getDeclaredField("theUnsafe")
            unsafeField.isAccessible = true
            val unsafe = unsafeField.get(null)

            val staticFieldBase = unsafeClass.getMethod("staticFieldBase", Field::class.java)
            val staticFieldOffset = unsafeClass.getMethod("staticFieldOffset", Field::class.java)
            val putObject = unsafeClass.getMethod(
                "putObject", Any::class.java, Long::class.javaPrimitiveType, Any::class.java
            )

            val base = staticFieldBase.invoke(unsafe, field)
            val offset = staticFieldOffset.invoke(unsafe, field) as Long
            putObject.invoke(unsafe, base, offset, value)
        } catch (e: Exception) {
            // Cannot modify Build fields on this JVM
        }
    }
}
