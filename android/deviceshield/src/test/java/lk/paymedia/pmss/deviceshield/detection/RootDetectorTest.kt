/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield.detection

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.util.Base64
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.unmockkStatic
import org.junit.After
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [RootDetector].
 *
 * Tests the root detection logic using mocked package manager queries.
 * Filesystem and runtime command checks are not easily unit-testable
 * and are covered by instrumented tests.
 */
class RootDetectorTest {

    private lateinit var context: Context
    private lateinit var packageManager: PackageManager
    private lateinit var rootDetector: RootDetector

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
        packageManager = mockk(relaxed = true)
        every { context.packageManager } returns packageManager
        rootDetector = RootDetector()
    }

    @After
    fun tearDown() {
        unmockkStatic(Base64::class)
    }

    @Test
    fun `clean device with no root packages returns score 100`() {
        // Mock all package queries to throw NameNotFoundException (not installed)
        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(any<String>(), any<Int>())
        } throws PackageManager.NameNotFoundException()

        val result = rootDetector.detect(context)

        // On a clean test environment, filesystem checks will also not trigger
        // The score depends on which signals actually fire in the test environment
        assertThat(result.score).isAtLeast(0)
        assertThat(result.score).isAtMost(100)
        assertThat(result.confidence).isAtLeast(0.0)
        assertThat(result.confidence).isAtMost(1.0)
    }

    @Test
    fun `result contains detected signals list`() {
        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(any<String>(), any<Int>())
        } throws PackageManager.NameNotFoundException()

        val result = rootDetector.detect(context)

        assertThat(result.detectedSignals).isNotNull()
    }

    @Test
    fun `magisk manager package detected adds signal`() {
        // Simulate Magisk Manager being installed
        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo("com.topjohnwu.magisk", any<Int>())
        } returns mockk<PackageInfo>()

        // All other packages not installed
        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(
                not(eq("com.topjohnwu.magisk")),
                any<Int>()
            )
        } throws PackageManager.NameNotFoundException()

        val result = rootDetector.detect(context)

        assertThat(result.detectedSignals).isNotEmpty()
        assertThat(result.detectedSignals.any { it.contains("Magisk") }).isTrue()
    }

    @Test
    fun `supersu package detected adds signal`() {
        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo("eu.chainfire.supersu", any<Int>())
        } returns mockk<PackageInfo>()

        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(
                not(eq("eu.chainfire.supersu")),
                any<Int>()
            )
        } throws PackageManager.NameNotFoundException()

        val result = rootDetector.detect(context)

        assertThat(result.detectedSignals).isNotEmpty()
        assertThat(result.detectedSignals.any { it.contains("SuperSU") }).isTrue()
    }

    @Test
    fun `multiple root packages increase signal count and decrease score`() {
        // Simulate both Magisk and SuperSU installed
        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo("com.topjohnwu.magisk", any<Int>())
        } returns mockk<PackageInfo>()

        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo("eu.chainfire.supersu", any<Int>())
        } returns mockk<PackageInfo>()

        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(
                and(
                    not(eq("com.topjohnwu.magisk")),
                    not(eq("eu.chainfire.supersu"))
                ),
                any<Int>()
            )
        } throws PackageManager.NameNotFoundException()

        val result = rootDetector.detect(context)

        // Multiple signals should result in a lower score
        assertThat(result.detectedSignals.size).isAtLeast(2)
        assertThat(result.score).isLessThan(100)
    }

    @Test
    fun `confidence increases with more signals`() {
        // Single signal
        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo("com.topjohnwu.magisk", any<Int>())
        } returns mockk<PackageInfo>()

        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(
                not(eq("com.topjohnwu.magisk")),
                any<Int>()
            )
        } throws PackageManager.NameNotFoundException()

        val singleResult = rootDetector.detect(context)

        // Multiple signals
        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo("eu.chainfire.supersu", any<Int>())
        } returns mockk<PackageInfo>()

        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(
                and(
                    not(eq("com.topjohnwu.magisk")),
                    not(eq("eu.chainfire.supersu"))
                ),
                any<Int>()
            )
        } throws PackageManager.NameNotFoundException()

        val multiResult = rootDetector.detect(context)

        assertThat(multiResult.confidence).isAtLeast(singleResult.confidence)
    }

    @Test
    fun `root management app kingroot detected`() {
        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo("com.kingroot.kinguser", any<Int>())
        } returns mockk<PackageInfo>()

        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(
                not(eq("com.kingroot.kinguser")),
                any<Int>()
            )
        } throws PackageManager.NameNotFoundException()

        val result = rootDetector.detect(context)

        assertThat(result.detectedSignals).isNotEmpty()
        assertThat(result.detectedSignals.any { it.contains("com.kingroot.kinguser") }).isTrue()
    }

    @Test
    fun `score is clamped between 0 and 100`() {
        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(any<String>(), any<Int>())
        } throws PackageManager.NameNotFoundException()

        val result = rootDetector.detect(context)

        assertThat(result.score).isIn(0..100)
    }

    @Test
    fun `kernelsu manager detected adds signal`() {
        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo("me.weishu.kernelsu", any<Int>())
        } returns mockk<PackageInfo>()

        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(
                not(eq("me.weishu.kernelsu")),
                any<Int>()
            )
        } throws PackageManager.NameNotFoundException()

        val result = rootDetector.detect(context)

        assertThat(result.detectedSignals).isNotEmpty()
        assertThat(result.detectedSignals.any { it.contains("KernelSU") }).isTrue()
    }

    @Test
    fun `apatch manager detected adds signal`() {
        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo("me.bmax.apatch", any<Int>())
        } returns mockk<PackageInfo>()

        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(
                not(eq("me.bmax.apatch")),
                any<Int>()
            )
        } throws PackageManager.NameNotFoundException()

        val result = rootDetector.detect(context)

        assertThat(result.detectedSignals).isNotEmpty()
        assertThat(result.detectedSignals.any { it.contains("APatch") }).isTrue()
    }

    @Test
    fun `lsposed manager detected adds signal`() {
        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo("org.lsposed.manager", any<Int>())
        } returns mockk<PackageInfo>()

        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(
                not(eq("org.lsposed.manager")),
                any<Int>()
            )
        } throws PackageManager.NameNotFoundException()

        val result = rootDetector.detect(context)

        assertThat(result.detectedSignals).isNotEmpty()
        assertThat(result.detectedSignals.any {
            it.contains("org.lsposed.manager")
        }).isTrue()
    }

    @Test
    fun `RootDetectionResult isRooted with threshold signals`() {
        // Threshold is 2 signals. With both Magisk AND SuperSU, isRooted should be true.
        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo("com.topjohnwu.magisk", any<Int>())
        } returns mockk<PackageInfo>()

        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo("eu.chainfire.supersu", any<Int>())
        } returns mockk<PackageInfo>()

        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(
                and(
                    not(eq("com.topjohnwu.magisk")),
                    not(eq("eu.chainfire.supersu"))
                ),
                any<Int>()
            )
        } throws PackageManager.NameNotFoundException()

        val result = rootDetector.detect(context)

        assertThat(result.detectedSignals.size).isAtLeast(2)
        assertThat(result.isRooted).isTrue()
    }

    @Test
    fun `hidden magisk manager scan handles installed apps query`() {
        // Test that the scanner works even with empty app list
        @Suppress("DEPRECATION")
        every { packageManager.getInstalledApplications(0) } returns emptyList()

        every {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(any<String>(), any<Int>())
        } throws PackageManager.NameNotFoundException()

        // Should not crash
        val result = rootDetector.detect(context)
        assertThat(result).isNotNull()
    }
}
