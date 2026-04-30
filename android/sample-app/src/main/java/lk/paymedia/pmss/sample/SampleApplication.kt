/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS Sample Application
 *
 * This file demonstrates the canonical SDK initialization pattern.
 * Audit reviewers: see PMSS.init() DSL and module registration below.
 */

package lk.paymedia.pmss.sample

import android.app.Application
import android.util.Log
import lk.paymedia.pmss.appshield.AppShieldModule
import lk.paymedia.pmss.core.PMSS
import lk.paymedia.pmss.core.PMSSConfig
import lk.paymedia.pmss.deviceshield.DeviceShieldModule
import lk.paymedia.pmss.overlayshield.OverlayShieldModule
import lk.paymedia.pmss.ratshield.RATShieldModule

/**
 * Sample Application demonstrating PMSS SDK integration.
 *
 * Integration requires two steps:
 * 1. Call [PMSS.init] with configuration in [Application.onCreate]
 * 2. Call [PMSS.registerModule] for each desired shield module
 *
 * The SDK is designed for single initialization — calling init() more
 * than once is a no-op with a log warning.
 */
class SampleApplication : Application() {

    override fun onCreate() {
        super.onCreate()

        // Step 1: Initialize PMSS with DSL configuration.
        // This sets up the policy engine, event signing, and device fingerprinting.
        // The onThreat callback fires on the Main thread for every detected threat.
        PMSS.init(this) {
            // JWT activation token from PayMedia console — auto-populates
            // appId, modules, configUrl, orgId, orgSlug, and madQuota.
            activationToken = "eyJraWQiOiJwbXNzLXNpZ25pbmcta2V5LXYxIiwidHlwIjoiSldUIiwiYWxnIjoiUlMyNTYifQ.eyJpc3MiOiJwbXNzLnBheW1lZGlhLmxrIiwic3ViIjoiMTMxMjc4MzctODJlMi00N2Y2LWExYjUtOWU1YjY1ODQ1YTYxIiwicG1zcyI6eyJvcmdfaWQiOiIyNzRlZWE4MS1hN2VmLTQ4NTctYTk1Mi0yNzI0NzZmMWY4NGMiLCJvcmdfc2x1ZyI6InRlc3RiYW5rIiwiYXBwX2lkIjoiZDI3NmMzOTAtZGU5ZC00MTc4LTgxNzAtOTkxNjFlZjQwYjYyIiwiYnVuZGxlX2lkIjoibGsucGF5bWVkaWEucG1zcy5zYW1wbGUiLCJwbGF0Zm9ybSI6ImFuZHJvaWQiLCJlbnZpcm9ubWVudCI6InNhbmRib3giLCJtb2R1bGVzIjpbIkFQUFNISUVMRCIsIlJBVFNISUVMRCIsIkRFVklDRVNISUVMRCIsIk9WRVJMQVlTSElFTEQiXSwiY29uZmlnX3VybCI6Imh0dHA6Ly9sb2NhbGhvc3Q6ODA4MSIsIm1hZF9xdW90YSI6MTAwMDAwfSwiZXhwIjoxODA2NzQxNjk0LCJpYXQiOjE3NzUyMDU2OTR9.ZiPBPxFzZNk2wofzqaVt0OO1yV6d6PCtZA7YKcElP9Eoe4aAB8w1rBhM52ek-a_Y-rXsTs0TEfobvvtaXAdCiN8YEumIjM2HAnHPASonaaENaU0PwTlxeFTroA1gVGVQs6Q4ap1gfw9Yq6Z19NZ0sEusORcVHNXCYNsqk-B4_cltdAhwrY-Ho5Y9YiPsUE992qN9uuZyHIMAsNOn866IurgVzs9YBxRkQn-1y4d4kkmAZ7dy_ZEmMmubULtpjEZsG_DNxIh4vOSFN-AMDyJJrS1KLiQ-nUa-ewxGLFSJnL-FhTGl4PlHQN1rpzFhsOP999ZGpVUGMYnjCgI3AcQYOg"

            // Offline mode: SDK works locally without a backend server.
            // Events are signed and queued but not flushed to network.
            offlineMode = true

            // Environment controls log verbosity (DEV = verbose, PRODUCTION = errors only)
            environment = PMSSConfig.Environment.DEV

            // Threat callback — invoked on Main thread for every detection.
            onThreat = { event ->
                Log.w(
                    "PMSS-Sample",
                    "Threat: ${event.threatClass} | severity=${event.severity} | " +
                        "action=${event.actionTaken} | pkg=${event.offenderPkg ?: "n/a"}"
                )
            }
        }

        // Step 2: Register shield modules.
        // Each module accepts an optional config object for fine-grained control.
        // Default configs enable all detectors with sensible thresholds.
        PMSS.registerModule(AppShieldModule())
        PMSS.registerModule(OverlayShieldModule())
        PMSS.registerModule(RATShieldModule())
        PMSS.registerModule(DeviceShieldModule())

        Log.i("PMSS-Sample", "PMSS SDK initialized in offline mode")
    }
}
