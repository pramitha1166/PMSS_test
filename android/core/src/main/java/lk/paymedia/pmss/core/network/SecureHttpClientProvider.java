/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.network;

import okhttp3.OkHttpClient;

/**
 * Provider interface for a certificate-pinned OkHttpClient.
 *
 * CryptoShield (or any external module) implements this interface
 * and registers it with the PMSS singleton. Core components
 * (ConfigManager, EventReporter) use it when available, falling
 * back to a plain OkHttpClient otherwise.
 *
 * This allows the core module to benefit from certificate pinning
 * without depending on the cryptoshield module.
 */
public interface SecureHttpClientProvider {

    /**
     * Creates or returns an OkHttpClient with certificate pinning
     * and TLS enforcement applied.
     *
     * @return A secured OkHttpClient instance.
     */
    OkHttpClient getSecureClient();
}
