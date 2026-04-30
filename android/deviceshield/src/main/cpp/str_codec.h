/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 *
 * Compile-time XOR string obfuscation for native detection strings.
 * Uses a different seed from the Kotlin StringObfuscator so that
 * cracking one does not compromise the other.
 */

#ifndef STR_CODEC_H
#define STR_CODEC_H

#include <stdint.h>
#include <stddef.h>

/* String identifiers */
enum {
    /* su binary paths */
    S_SBIN_SU = 0,
    S_XBIN_SU,
    S_BIN_SU,
    S_USR_BIN_SU,
    S_VENDOR_BIN_SU,
    S_LOCAL_XBIN_SU,
    S_LOCAL_BIN_SU,
    S_LOCAL_SU,

    /* Magisk paths */
    S_SBIN_MAGISK,
    S_DATA_ADB_MAGISK,
    S_DATA_ADB_MODULES,

    /* proc paths */
    S_PROC_SELF_MAPS,
    S_PROC_SELF_MOUNTINFO,
    S_PROC_SELF_STATUS,
    S_PROC_SELF_NS_MNT,
    S_PROC_1_NS_MNT,
    S_PROC_NET_UNIX,

    /* Search patterns */
    S_PAT_MAGISK,
    S_PAT_ZYGISK,
    S_PAT_RIRU,
    S_PAT_LSPOSED,
    S_PAT_LIBSU,
    S_PAT_SHAMIKO,
    S_PAT_DATA_ADB,
    S_PAT_BUSYBOX,
    S_PAT_SUPERSU,
    S_PAT_TMPFS,
    S_PAT_SBIN,
    S_PAT_DEBUG_RAMDISK,
    S_PAT_WORKER,

    /* TracerPid label */
    S_TRACER_PID,

    /* System properties */
    S_PROP_MAGISK_DAEMON,
    S_PROP_MAGISK_SERVICE,
    S_PROP_PERSIST_MAGISK_HIDE,
    S_PROP_MAGISK_VERSION,
    S_PROP_BOOT_VERIFIEDBOOT,
    S_PROP_BOOT_FLASH_LOCKED,
    S_PROP_BOOT_VBMETA_STATE,
    S_PROP_RO_SECURE,
    S_PROP_ADB_ROOT,
    S_PROP_ADB_SECURE,

    /* Xposed/LSPosed/hook detection patterns */
    S_PAT_LSPLANT,
    S_PAT_LSPD,
    S_PAT_XPOSEDBRIDGE,
    S_PAT_EDXPOSED,
    S_PAT_ROOTCLOAK,
    S_PAT_XPRIVACY,
    S_PAT_HIDEMYAPPLIST,
    S_PAT_DEROBV,
    S_PAT_ANON_EXEC,

    /* Xposed/LSPosed file paths */
    S_DATA_ADB_LSPD,
    S_DATA_ADB_ZYGISK_LSPOSED,

    /* KernelSU / APatch / SUSFS paths */
    S_KSU_DIR,
    S_KSU_BIN,
    S_KSU_SUSFS,
    S_APATCH_DIR,
    S_TRICKY_STORE,

    /* Frida paths and patterns */
    S_FRIDA_SERVER,
    S_FRIDA_RE,
    S_PAT_FRIDA,
    S_PAT_FRIDA_AGENT,
    S_PAT_FRIDA_GADGET,
    S_PAT_LIBFRIDA,
    S_PAT_GAMEGUARDIAN,

    /* Zygisk hiding module directories */
    S_MOD_ZYGISKSU,
    S_MOD_ZYGISK_ASSISTANT,
    S_MOD_NOHELLO,
    S_MOD_SHAMIKO,
    S_MOD_PIF,
    S_MOD_REZYGISK,
    S_MOD_CHERISH,

    /* Additional map patterns */
    S_PAT_KERNELSU,
    S_PAT_APATCH,
    S_PAT_ZYGISKSU,
    S_PAT_REZYGISK,
    S_PAT_NOHELLO,
    S_PAT_SUSFS,

    /* Mount count anomaly detection */
    S_PROC_SELF_MOUNTS,
    S_PROC_1_MOUNTS,

    /* SELinux context detection */
    S_PROC_SELF_ATTR_CUR,
    S_PAT_MAGISK_SELINUX,
    S_PAT_SU_SELINUX,
    S_PAT_ZYGOTE_SELINUX,

    /* Debug build / emulator root properties */
    S_PROP_RO_DEBUGGABLE,
    S_PROP_RO_BUILD_TYPE,
    S_PROP_RO_BUILD_TAGS,
    S_PAT_TEST_KEYS,
    S_PAT_USERDEBUG,
    S_PAT_ENG,

    /* Signal description strings */
    S_SIG_SU_BINARY,
    S_SIG_MAPS_LIB,
    S_SIG_MNT_NS,
    S_SIG_MOUNTINFO_TMPFS,
    S_SIG_MOUNTINFO_OVERLAY,
    S_SIG_PROP_MAGISK,
    S_SIG_PROP_BOOTLOADER,
    S_SIG_PROP_INSECURE,
    S_SIG_TRACER,
    S_SIG_UNIX_SOCKET,
    S_SIG_XPOSED_FRAMEWORK,
    S_SIG_HOOK_ARTIFACTS,
    S_SIG_ANON_EXEC,
    S_SIG_KERNEL_ROOT,
    S_SIG_FRIDA,
    S_SIG_HIDING_MODULES,
    S_SIG_MOUNT_ANOMALY,
    S_SIG_SELINUX,
    S_SIG_PROP_DEBUG,
    S_SIG_EMULATOR_ROOT,

    /* Timing-based hook detection */
    S_TIMING_PROBE_PATH,
    S_SIG_TIMING_ANOMALY,

    /* DEX integrity check */
    S_CLASSES_DEX,
    S_SIG_DEX_INTEGRITY,

    /* Enhanced anti-debug */
    S_PROC_SELF_WCHAN,
    S_PAT_PTRACE_STOP,
    S_PAT_CAPEFF,
    S_SIG_DEBUGGER,
    S_SIG_CAPS_ELEVATED,

    S_COUNT
};

/*
 * Decode a string by ID. Returns a pointer to a static thread-local
 * buffer. The pointer is valid until the next call from the same thread.
 */
const char* sc_get(int id);

#endif /* STR_CODEC_H */
