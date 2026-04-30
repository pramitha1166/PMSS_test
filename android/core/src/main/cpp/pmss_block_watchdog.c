/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 *
 * F8 — BLOCK-activity watchdog.
 *
 * After ActionEnforcer launches PMSSBlockedActivity it starts this
 * native thread. Every WATCHDOG_TICK_MS the thread calls back into
 * Kotlin (`PMSSNative.watchdogTick()`) which:
 *   - returns 0 if the BLOCK UI is currently foreground (all good),
 *   - returns 1 if the BLOCK UI was dismissed and was re-launched,
 *   - returns 2 if the BLOCK UI was dismissed and re-launch failed
 *     (attacker may have hooked startActivity); the native side
 *     increments a failure counter and escalates to nativeKill()
 *     after WATCHDOG_MAX_FAILURES consecutive misses.
 *
 * The watchdog lives in native code specifically because the sensitive
 * branch — "escalate to exit_group" — must not be reachable from a
 * Java-layer hook. The Kotlin-side foreground check is inherently
 * hookable, but a false "ok" response only prolongs the attacker's
 * attack: the persistent kill_requested flag written before BLOCK
 * launched will still re-enforce on cold start (Part B).
 *
 * We use CLOCK_MONOTONIC via clock_nanosleep and a plain pthread.
 */

#include <jni.h>
#include <pthread.h>
#include <time.h>
#include <stdatomic.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <signal.h>

/* Tick cadence — every 500ms we poll the UI foreground state. */
#define WATCHDOG_TICK_MS        500

/* Consecutive failed re-launches before we escalate to exit_group. */
#define WATCHDOG_MAX_FAILURES   3

/* Forward declaration of the native kill primitive (pmss_kill.c). */
#if defined(__aarch64__)
static inline void pmss_watchdog_exit_group(int code) {
    register long x0 asm("x0") = (long) code;
    register long x8 asm("x8") = (long) __NR_exit_group;
    asm volatile("svc #0" : : "r"(x0), "r"(x8) : "memory");
    __builtin_unreachable();
}
#elif defined(__arm__)
/* See pmss_kill.c for the armv7a rationale — thumb reserves r7. */
static inline void pmss_watchdog_exit_group(int code) {
    syscall(__NR_exit_group, code);
    __builtin_unreachable();
}
#else
static inline void pmss_watchdog_exit_group(int code) {
    syscall(__NR_exit_group, code);
    __builtin_unreachable();
}
#endif

/* JavaVM pinned at System.loadLibrary time (JNI_OnLoad below). */
static JavaVM *g_vm = NULL;

/* One-shot latch so repeated startBlockWatchdog() calls don't spawn
 * multiple watchdog threads. */
static atomic_int g_watchdog_started = 0;

/* Cached jclass/jmethodID for the tick callback. Resolved once per
 * watchdog lifetime to avoid per-tick class lookups. */
static jclass g_pmss_native_cls = NULL;
static jmethodID g_tick_mid = NULL;

JNIEXPORT jint JNICALL
JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void) reserved;
    g_vm = vm;
    return JNI_VERSION_1_6;
}

static void *watchdog_main(void *arg) {
    (void) arg;

    JNIEnv *env = NULL;
    if ((*g_vm)->AttachCurrentThread(g_vm, &env, NULL) != JNI_OK) {
        /* Without JNI we cannot poll — bail out silently. The persistent
         * kill_requested flag still guarantees cold-start enforcement. */
        return NULL;
    }

    /* Resolve the static tick callback exactly once. */
    if (g_pmss_native_cls == NULL) {
        jclass local = (*env)->FindClass(env,
            "lk/paymedia/pmss/core/native/PMSSNative");
        if (local == NULL) {
            (*g_vm)->DetachCurrentThread(g_vm);
            return NULL;
        }
        g_pmss_native_cls = (jclass) (*env)->NewGlobalRef(env, local);
        (*env)->DeleteLocalRef(env, local);
        g_tick_mid = (*env)->GetStaticMethodID(env,
            g_pmss_native_cls, "watchdogTick", "()I");
        if (g_tick_mid == NULL) {
            (*g_vm)->DetachCurrentThread(g_vm);
            return NULL;
        }
    }

    int consecutive_failures = 0;
    struct timespec sleep_ts;
    sleep_ts.tv_sec  = WATCHDOG_TICK_MS / 1000;
    sleep_ts.tv_nsec = (long) (WATCHDOG_TICK_MS % 1000) * 1000000L;

    for (;;) {
        nanosleep(&sleep_ts, NULL);

        jint status = (*env)->CallStaticIntMethod(env,
            g_pmss_native_cls, g_tick_mid);

        /* A pending JNI exception would otherwise latch; clear it and
         * treat as "unknown" → conservative no-op. */
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
            continue;
        }

        switch (status) {
        case 0:
            /* BLOCK UI is foreground — healthy. */
            consecutive_failures = 0;
            break;
        case 1:
            /* Re-launched successfully — reset failure counter. */
            consecutive_failures = 0;
            break;
        case 2:
            consecutive_failures++;
            if (consecutive_failures >= WATCHDOG_MAX_FAILURES) {
                /* Attacker has broken BLOCK-activity re-launch. Terminate
                 * via raw syscall — this path is unhookable from Java. */
                (*g_vm)->DetachCurrentThread(g_vm);
                pmss_watchdog_exit_group(1);
                /* Unreachable. */
            }
            break;
        default:
            /* Unknown status code — stay conservative. */
            break;
        }
    }

    /* Unreachable. */
}

/*
 * JNI entry — PMSSNative.startBlockWatchdog()
 *
 * Spawns a single pthread that polls the BLOCK-activity state. Safe to
 * call multiple times; only the first call starts a thread.
 */
JNIEXPORT void JNICALL
Java_lk_paymedia_pmss_core_native_PMSSNative_startBlockWatchdog(
    JNIEnv *env, jclass clazz) {
    (void) env;
    (void) clazz;

    int expected = 0;
    if (!atomic_compare_exchange_strong(&g_watchdog_started, &expected, 1)) {
        return;
    }

    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    /* 64 KiB stack is plenty for one JNI call per tick. */
    pthread_attr_setstacksize(&attr, 64 * 1024);
    (void) pthread_create(&tid, &attr, watchdog_main, NULL);
    pthread_attr_destroy(&attr);
}
