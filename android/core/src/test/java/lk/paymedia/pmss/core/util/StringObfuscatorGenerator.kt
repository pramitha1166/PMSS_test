/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 *
 * Development-time utility to generate obfuscated string blobs.
 * Run as a JUnit test to print the encoded constants.
 */

package lk.paymedia.pmss.core.util

import android.util.Base64
import io.mockk.every
import io.mockk.mockkStatic
import io.mockk.unmockkStatic
import org.junit.After
import org.junit.Before
import org.junit.Test

/**
 * Generates obfuscated Base64 blobs for all detection string constants.
 *
 * Run this test and copy the output into the respective detector files.
 * This is a development tool, not a runtime dependency.
 */
class StringObfuscatorGenerator {

    @Before
    fun setUp() {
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
    fun generateRootDetectorBlobs() {
        println("=== RootDetector Obfuscated Blobs ===\n")

        val suBinaryPaths = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/usr/bin/su",
            "/vendor/bin/su",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/data/local/su",
            "/system/bin/.ext/.su",
            "/system/bin/failsafe/su",
            "/system/sd/xbin/su",
            "/system/etc/.installed_su_daemon",
            "/product/bin/su",
            "/apex/com.android.runtime/bin/su",
            "/data/adb/ksu/bin/su",
            "/data/adb/ap/bin/su",
            "/dev/com.koushikdutta.superuser.daemon/"
        )
        printBlob("SU_BINARY_PATHS", suBinaryPaths)

        val rootMgmtPackages = listOf(
            "com.topjohnwu.magisk",
            "io.github.vvb2060.magisk",
            "eu.chainfire.supersu",
            "com.kingroot.kinguser",
            "com.kingo.root",
            "com.noshufou.android.su",
            "com.thirdparty.superuser",
            "com.yellowes.su",
            "com.koushikdutta.superuser",
            "com.zachspong.temprootremovejb",
            "com.ramdroid.appquarantine",
            "me.weishu.kernelsu",
            "me.bmax.apatch",
            "moe.shizuku.privileged.api",
            "org.lsposed.manager",
            "org.meowcat.edxposed.manager",
            "com.devadvance.rootcloak",
            "com.devadvance.rootcloakplus",
            "com.amphoras.hidemyroot",
            "com.saurik.substrate"
        )
        printBlob("ROOT_MANAGEMENT_PACKAGES", rootMgmtPackages)

        val magiskPackages = listOf(
            "com.topjohnwu.magisk",
            "io.github.vvb2060.magisk",
            "de.robv.android.xposed.installer"
        )
        printBlob("MAGISK_PACKAGES", magiskPackages)

        val magiskPaths = listOf(
            "/sbin/.magisk",
            "/data/adb/magisk",
            "/data/adb/modules"
        )
        printBlob("MAGISK_PATHS", magiskPaths)

        val shamikoPaths = listOf(
            "/data/adb/modules/zygisk_shamiko",
            "/data/adb/modules/shamiko",
            "/data/adb/shamiko"
        )
        printBlob("SHAMIKO_PATHS", shamikoPaths)

        val kernelsuPackages = listOf(
            "me.weishu.kernelsu",
            "com.risingos.kernelsu"
        )
        printBlob("KERNELSU_PACKAGES", kernelsuPackages)

        val kernelsuPaths = listOf(
            "/data/adb/ksu",
            "/data/adb/ksud"
        )
        printBlob("KERNELSU_PATHS", kernelsuPaths)

        val apatchPaths = listOf(
            "/data/adb/apatch",
            "/data/adb/ap"
        )
        printBlob("APATCH_PATHS", apatchPaths)

        // Single strings
        printSingle("ZYGISK_PATH", "/data/adb/magisk/zygisk")
        printSingle("SUPERUSER_APK", "/system/app/Superuser.apk")
        printSingle("WHICH_SU", "which su")
        printSingle("SU_CMD", "su")
        printSingle("ID_CMD", "id")
        printSingle("GETENFORCE", "getenforce")
        printSingle("PROC_MOUNTS", "/proc/mounts")
        printSingle("PROC_SELF_MOUNTINFO", "/proc/self/mountinfo")
        printSingle("PROC_SELF_MAPS", "/proc/self/maps")
        printSingle("PROC_SELF_STATUS", "/proc/self/status")
        printSingle("PROC_SELF_ENVIRON", "/proc/self/environ")
        printSingle("PROC_NET_UNIX", "/proc/net/unix")

        val magiskInitProps = listOf(
            "init.svc.magisk_daemon",
            "init.svc.magisk_service",
            "persist.magisk.hide",
            "ro.magisk.disable",
            "magisk.version"
        )
        printBlob("MAGISK_INIT_PROPS", magiskInitProps)

        val suspiciousMapsPatterns = listOf(
            "magisk",
            "libmount_override",
            "zygisk",
            "riru",
            "lsposed",
            "shamiko"
        )
        printBlob("SUSPICIOUS_MAPS_PATTERNS", suspiciousMapsPatterns)

        // Magisk component patterns
        val magiskComponentPatterns = listOf(
            "magisk",
            "topjohnwu",
            "superuser",
            "supersu",
            "kernelsu",
            "apatch"
        )
        printBlob("MAGISK_COMPONENT_PATTERNS", magiskComponentPatterns)

        // Single strings (additional)
        printSingle("SUPERSU_PKG", "eu.chainfire.supersu")
        printSingle("DAEMONSU_PATH", "/system/xbin/daemonsu")
        printSingle("MAGISK_HIDE_PROP", "getprop persist.sys.magisk.hide")
        printSingle("KERNELSU_VERSION_PROP", "ro.kernel.ksu.version")
        printSingle("APATCH_PKG", "me.bmax.apatch")

        val bootloaderProps = listOf(
            "ro.boot.verifiedbootstate",
            "ro.boot.flash.locked",
            "ro.boot.vbmeta.device_state"
        )
        printBlob("BOOTLOADER_PROPS", bootloaderProps)

        val buildSecurityProps = listOf(
            "ro.secure",
            "service.adb.root",
            "ro.adb.secure"
        )
        printBlob("BUILD_SECURITY_PROPS", buildSecurityProps)

        val shamikoDenylistPaths = listOf(
            "/data/adb/magisk/denylist",
            "/data/adb/magisk/sulist"
        )
        printBlob("SHAMIKO_DENYLIST_PATHS", shamikoDenylistPaths)

        val nativeMagiskLibs = listOf(
            "libmagisk.so",
            "libbusybox.so",
            "libmagiskboot.so"
        )
        printBlob("NATIVE_MAGISK_LIBS", nativeMagiskLibs)

        val procMapsPatterns = listOf(
            "libmagisk",
            "magiskpolicy",
            "busybox",
            "/su/",
            "/data/adb/",
            "supersu",
            "libsupol",
            "daemonsu"
        )
        printBlob("PROC_MAPS_PATTERNS", procMapsPatterns)

        val magiskSocketPatterns = listOf(
            "magisk",
            "/sbin/.magisk",
            "magiskd",
            "/debug_ramdisk"
        )
        printBlob("MAGISK_SOCKET_PATTERNS", magiskSocketPatterns)

        val masqueradeMapPatterns = listOf(
            "libmagisk",
            "magiskpolicy",
            "busybox",
            "/data/adb/"
        )
        printBlob("MASQUERADE_MAP_PATTERNS", masqueradeMapPatterns)
    }

    @Test
    fun generateEmulatorDetectorBlobs() {
        println("=== EmulatorDetector Obfuscated Blobs ===\n")

        val emulatorFingerprints = listOf(
            "generic", "sdk", "google_sdk", "genymotion", "vbox86p", "nox", "ttvm_hdragon"
        )
        printBlob("EMULATOR_FINGERPRINTS", emulatorFingerprints)

        val emulatorModels = listOf(
            "emulator", "android sdk built for x86", "android sdk built for arm",
            "google_sdk", "droid4x", "tiantianvm"
        )
        printBlob("EMULATOR_MODELS", emulatorModels)

        val emulatorManufacturers = listOf("genymotion", "unknown", "chromium")
        printBlob("EMULATOR_MANUFACTURERS", emulatorManufacturers)

        val emulatorHardware = listOf("goldfish", "ranchu", "vbox86", "nox", "ttvm_x86")
        printBlob("EMULATOR_HARDWARE", emulatorHardware)

        val emulatorProducts = listOf(
            "sdk", "sdk_x86", "sdk_x86_64", "sdk_gphone_x86", "sdk_gphone64_x86_64",
            "vbox86p", "nox", "google_sdk"
        )
        printBlob("EMULATOR_PRODUCTS", emulatorProducts)

        val qemuFiles = listOf(
            "/dev/qemu_pipe", "/dev/socket/qemud", "/dev/qemu_trace",
            "/system/lib/libc_malloc_debug_qemu.so", "/sys/qemu_trace",
            "/system/bin/qemu-props"
        )
        printBlob("QEMU_FILES", qemuFiles)

        val emulatorSpecificFiles = listOf(
            "/fstab.nox", "/init.nox.rc", "/ueventd.nox.rc",
            "/system/bin/nox-prop", "/system/bin/noxd", "/system/lib/libnoxd.so",
            "/system/lib/libnoxspeedup.so",
            "/mnt/windows/BstSharedFolder", "/sdcard/windows/BstSharedFolder",
            "/system/bin/bstfolderd", "/system/lib/libbluestacks.so",
            "/system/bin/ldmountsf", "/system/lib/libldutils.so",
            "/init.android_x86.rc",
            "/system/bin/microvirtd", "/init.memu.rc", "/ueventd.memu.rc",
            "/fstab.andy", "/ueventd.andy.rc",
            "/dev/vboxguest", "/dev/vboxuser", "/system/lib/vboxsf.ko",
            "/system/lib/hw/gralloc.vbox86.so", "/system/lib/hw/camera.vbox86.so",
            "/dev/socket/genyd", "/system/bin/genybaseband",
            "/system/lib/libhoudini.so", "/system/lib64/libhoudini.so"
        )
        printBlob("EMULATOR_SPECIFIC_FILES", emulatorSpecificFiles)

        val emulatorProperties = listOf(
            "init.svc.noxd", "ro.nox.features", "persist.nox.service",
            "persist.nox.gps.latitude", "persist.nox.gps.longitude",
            "ro.bild.remixos.version",
            "ro.bsp.version", "ro.product.bsp", "init.svc.bstfolderd",
            "ro.product.ldplayer", "init.svc.ldmountsf",
            "ro.product.memu", "init.svc.microvirtd",
            "ro.kernel.android.qemud", "ro.hardware.virtual_device"
        )
        printBlob("EMULATOR_PROPERTIES", emulatorProperties)

        val emulatorPackages = listOf(
            "com.bluestacks.settings", "com.bluestacks.appmart",
            "com.bignox.app.store.hd", "com.bignox.appcenter",
            "com.bignox.google.installer",
            "com.vphone.helper", "com.vphone.launcher",
            "com.microvirt.memuime", "com.microvirt.tools", "com.microvirt.guide",
            "com.google.android.launcher.layouts.genymotion",
            "com.ldmnq.launcher3", "com.changzhi.ldplayer"
        )
        printBlob("EMULATOR_PACKAGES", emulatorPackages)

        val emulatorImeiPatterns = listOf(
            "000000000000000", "012345678912345", "e21833235b6eef10"
        )
        printBlob("EMULATOR_IMEI_PATTERNS", emulatorImeiPatterns)
    }

    @Test
    fun generateIntegrityCheckerBlobs() {
        println("=== IntegrityChecker Obfuscated Blobs ===\n")

        val fridaFiles = listOf(
            "/data/local/tmp/frida-server",
            "/data/local/tmp/re.frida.server",
            "/data/local/tmp/frida-agent",
            "/sdcard/frida-server"
        )
        printBlob("FRIDA_FILES", fridaFiles)

        val xposedClasses = listOf(
            "de.robv.android.xposed.XposedBridge",
            "de.robv.android.xposed.XposedHelpers",
            "de.robv.android.xposed.XC_MethodHook",
            "org.lsposed.lspd.core.Main"
        )
        printBlob("XPOSED_CLASSES", xposedClasses)

        val xposedPackages = listOf(
            "de.robv.android.xposed.installer",
            "org.lsposed.manager",
            "io.github.lsposed.manager"
        )
        printBlob("XPOSED_PACKAGES", xposedPackages)

        val substrateClasses = listOf(
            "com.saurik.substrate.MS",
            "com.saurik.substrate.MS\$MethodPointer"
        )
        printBlob("SUBSTRATE_CLASSES", substrateClasses)

        printSingle("FRIDA_KEYWORD", "frida")
        printSingle("GADGET_KEYWORD", "gadget")
        printSingle("SUBSTRATE_KEYWORD", "substrate")
        printSingle("XPOSED_KEYWORD", "xposed")
    }

    private fun printBlob(name: String, strings: List<String>) {
        val blob = StringObfuscator.encList(strings)
        println("private val $name by lazy { StringObfuscator.decList(\"$blob\") }")
        // Verify round-trip
        val decoded = StringObfuscator.decList(blob)
        assert(decoded == strings) { "Round-trip failed for $name" }
        println()
    }

    private fun printSingle(name: String, value: String) {
        val blob = StringObfuscator.encStr(value)
        println("private val $name by lazy { StringObfuscator.decStr(\"$blob\") }")
        val decoded = StringObfuscator.decStr(blob)
        assert(decoded == value) { "Round-trip failed for $name" }
        println()
    }
}
