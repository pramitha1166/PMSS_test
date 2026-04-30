/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core

import com.google.common.truth.Truth.assertThat
import org.junit.Test
import org.w3c.dom.Element
import org.w3c.dom.Node
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * Static assertions over every PMSS SDK AndroidManifest.xml to enforce
 * security finding F13: no PMSS-internal component may be exported.
 *
 * This test runs at the JVM unit-test layer — it parses the source
 * manifests directly (not the merged manifest) so it runs without
 * Robolectric or an Android runtime. Because every PMSS library
 * module's source manifest is authoritative, covering the sources is
 * sufficient to guarantee the merged manifest is also safe.
 *
 * For every `<activity>`, `<service>`, `<receiver>`, or `<provider>`
 * found under `android/<module>/src/main/AndroidManifest.xml`, we
 * assert:
 *
 *  - `android:exported` is explicitly set (Android 12+ requirement).
 *  - The value is `false`, OR the component is gated by the signature
 *    permission `lk.paymedia.pmss.permission.INTERNAL`.
 */
class ManifestSecurityTest {

    private val androidNs = "http://schemas.android.com/apk/res/android"
    private val requiredPermission = "lk.paymedia.pmss.permission.INTERNAL"

    /** PMSS SDK modules that ship a main AndroidManifest.xml. */
    private val sdkModules = listOf(
        "core",
        "appshield",
        "overlayshield",
        "ratshield",
        "deviceshield"
    )

    @Test
    fun `every SDK component is non-exported or gated by signature permission`() {
        val repoRoot = locateRepoRoot()
        val failures = mutableListOf<String>()
        var componentsChecked = 0

        for (module in sdkModules) {
            val manifest = File(repoRoot, "android/$module/src/main/AndroidManifest.xml")
            if (!manifest.exists()) {
                // Module exists but has no manifest — nothing to check.
                continue
            }

            val doc = DocumentBuilderFactory.newInstance()
                .apply { isNamespaceAware = true }
                .newDocumentBuilder()
                .parse(manifest)

            for (tag in listOf("activity", "service", "receiver", "provider")) {
                val nodes = doc.getElementsByTagName(tag)
                for (i in 0 until nodes.length) {
                    val node = nodes.item(i) as? Element ?: continue
                    componentsChecked++

                    val name = node.getAttributeNS(androidNs, "name")
                        .ifEmpty { "<unnamed>" }
                    val exportedAttr = node.getAttributeNodeNS(androidNs, "exported")
                    val permission = node.getAttributeNS(androidNs, "permission")

                    val location = "$module/$tag[$name]"

                    if (exportedAttr == null) {
                        failures += "$location is missing android:exported (must be explicit)"
                        continue
                    }

                    val exported = exportedAttr.value
                    when (exported) {
                        "false" -> { /* ok */ }
                        "true" -> {
                            if (permission != requiredPermission) {
                                failures += "$location is exported=true without " +
                                    "android:permission=\"$requiredPermission\""
                            }
                        }
                        else -> failures += "$location has unexpected " +
                            "android:exported=\"$exported\""
                    }
                }
            }
        }

        assertThat(failures).isEmpty()
        // Sanity check: we expect at least one component (PMSSBlockedActivity)
        // to be covered by this audit. If this number ever drops to zero the
        // test is silently passing for the wrong reason.
        assertThat(componentsChecked).isAtLeast(1)
    }

    @Test
    fun `core manifest declares the signature-level internal permission`() {
        val repoRoot = locateRepoRoot()
        val manifest = File(repoRoot, "android/core/src/main/AndroidManifest.xml")
        assertThat(manifest.exists()).isTrue()

        val doc = DocumentBuilderFactory.newInstance()
            .apply { isNamespaceAware = true }
            .newDocumentBuilder()
            .parse(manifest)

        val permissions = doc.getElementsByTagName("permission")
        var found = false
        for (i in 0 until permissions.length) {
            val node = permissions.item(i) as? Element ?: continue
            if (node.getAttributeNS(androidNs, "name") == requiredPermission) {
                assertThat(node.getAttributeNS(androidNs, "protectionLevel"))
                    .isEqualTo("signature")
                found = true
            }
        }
        assertThat(found).isTrue()
    }

    /**
     * Walk up from the current working directory until we find the
     * repository root (identified by the `android/` directory).
     * Gradle runs JVM tests with the module directory as CWD.
     */
    private fun locateRepoRoot(): File {
        var dir: File? = File(".").absoluteFile.canonicalFile
        while (dir != null) {
            if (File(dir, "android").isDirectory &&
                File(dir, "android/core/src/main/AndroidManifest.xml").exists()
            ) {
                return dir
            }
            dir = dir.parentFile
        }
        error(
            "Could not locate PMSS repo root from " +
                File(".").absolutePath + " — ManifestSecurityTest needs the " +
                "android/ source tree to be reachable."
        )
    }

    @Suppress("unused")
    private fun Node.debugString(): String =
        "<${nodeName}>" // kept for future diagnostics
}
