/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield.detection

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.os.Build
import lk.paymedia.pmss.core.util.PMSSLogger

/**
 * Result of the network security assessment.
 *
 * @property score Trust score from 0 (highly insecure) to 100 (secure network).
 * @property networkType The type of active network connection.
 * @property isVpnActive Whether a VPN tunnel is active.
 * @property isOpenWifi Whether the device is connected to an unencrypted WiFi.
 * @property connectionDetail Human-readable description of the connection state.
 */
data class NetworkSecurityResult(
    val score: Int,
    val networkType: NetworkType,
    val isVpnActive: Boolean,
    val isOpenWifi: Boolean,
    val connectionDetail: String
)

/**
 * Classification of the active network connection type.
 */
enum class NetworkType {
    /** Connected via cellular data (3G/4G/5G). */
    CELLULAR,

    /** Connected via WiFi network. */
    WIFI,

    /** Connected via Ethernet. */
    ETHERNET,

    /** A VPN tunnel is active. */
    VPN,

    /** No active network connection. */
    NONE
}

/**
 * Evaluates the security posture of the device's active network connection.
 *
 * An open (unencrypted) WiFi network without VPN protection is the least
 * secure scenario, as it is susceptible to man-in-the-middle attacks.
 * Cellular connections and VPN tunnels provide higher trust.
 *
 * ## Scoring
 *
 * | Condition                                 | Score |
 * |-------------------------------------------|-------|
 * | Cellular or VPN active                    | 100   |
 * | Encrypted WiFi (WPA2/WPA3)               | 80    |
 * | Open WiFi with no VPN                     | 30    |
 * | No network connection                     | 80    |
 *
 * ## Thread Safety
 *
 * This class is stateless and safe to call from any thread.
 */
class NetworkSecurityChecker {

    /**
     * Assesses the current network security posture.
     *
     * @param context The application [Context].
     * @return A [NetworkSecurityResult] with the trust score and details.
     */
    fun check(context: Context): NetworkSecurityResult {
        val connectivityManager = context.getSystemService(
            Context.CONNECTIVITY_SERVICE
        ) as? ConnectivityManager

        if (connectivityManager == null) {
            PMSSLogger.w(TAG, "ConnectivityManager unavailable")
            return NetworkSecurityResult(
                score = 80,
                networkType = NetworkType.NONE,
                isVpnActive = false,
                isOpenWifi = false,
                connectionDetail = "connectivity_unavailable"
            )
        }

        val activeNetwork = connectivityManager.activeNetwork
        if (activeNetwork == null) {
            PMSSLogger.d(TAG, "No active network")
            return NetworkSecurityResult(
                score = 80,
                networkType = NetworkType.NONE,
                isVpnActive = false,
                isOpenWifi = false,
                connectionDetail = "no_active_network"
            )
        }

        val capabilities = connectivityManager.getNetworkCapabilities(activeNetwork)
        if (capabilities == null) {
            PMSSLogger.d(TAG, "No network capabilities available")
            return NetworkSecurityResult(
                score = 80,
                networkType = NetworkType.NONE,
                isVpnActive = false,
                isOpenWifi = false,
                connectionDetail = "no_capabilities"
            )
        }

        val isVpnActive = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        val networkType = determineNetworkType(capabilities, isVpnActive)
        val isOpenWifi = networkType == NetworkType.WIFI && isWifiOpen(context)

        val (score, detail) = evaluateScore(networkType, isVpnActive, isOpenWifi)

        PMSSLogger.d(
            TAG,
            "Network security check: type=$networkType, vpn=$isVpnActive, " +
                "openWifi=$isOpenWifi, detail=$detail, score=$score"
        )

        return NetworkSecurityResult(
            score = score,
            networkType = networkType,
            isVpnActive = isVpnActive,
            isOpenWifi = isOpenWifi,
            connectionDetail = detail
        )
    }

    /**
     * Determines the primary network type from capabilities.
     */
    private fun determineNetworkType(
        capabilities: NetworkCapabilities,
        isVpnActive: Boolean
    ): NetworkType {
        return when {
            isVpnActive -> NetworkType.VPN
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> NetworkType.CELLULAR
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> NetworkType.WIFI
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> NetworkType.ETHERNET
            else -> NetworkType.NONE
        }
    }

    /**
     * Evaluates the security score based on network conditions.
     */
    private fun evaluateScore(
        networkType: NetworkType,
        isVpnActive: Boolean,
        isOpenWifi: Boolean
    ): Pair<Int, String> {
        return when {
            isVpnActive -> 100 to "vpn_active"
            networkType == NetworkType.CELLULAR -> 100 to "cellular"
            networkType == NetworkType.WIFI && !isOpenWifi -> 80 to "encrypted_wifi"
            networkType == NetworkType.WIFI && isOpenWifi -> 30 to "open_wifi_no_vpn"
            networkType == NetworkType.ETHERNET -> 80 to "ethernet"
            networkType == NetworkType.NONE -> 80 to "no_connection"
            else -> 80 to "unknown"
        }
    }

    /**
     * Checks whether the currently connected WiFi network is open
     * (unencrypted) by inspecting the WiFi security capabilities.
     *
     * @param context The application context.
     * @return `true` if the current WiFi has no encryption (open network).
     */
    @Suppress("DEPRECATION")
    private fun isWifiOpen(context: Context): Boolean {
        return try {
            val wifiManager = context.applicationContext.getSystemService(
                Context.WIFI_SERVICE
            ) as? WifiManager ?: return false

            val wifiInfo = wifiManager.connectionInfo ?: return false

            // On API 31+, WifiInfo.getNetworkId() is deprecated but
            // we use it as a basic connectivity indicator
            if (wifiInfo.networkId == -1) {
                return false // Not connected to a WiFi network
            }

            // Check configured networks for security type
            val configuredNetworks = wifiManager.configuredNetworks
            if (configuredNetworks != null) {
                val currentNetwork = configuredNetworks.find {
                    it.networkId == wifiInfo.networkId
                }
                if (currentNetwork != null) {
                    val capabilities = currentNetwork.allowedKeyManagement
                    // If no key management is set, the network is open
                    return capabilities.isEmpty ||
                        (capabilities.cardinality() == 1 && capabilities.get(0))
                }
            }

            // If we cannot determine, assume encrypted (conservative)
            false
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Failed to check WiFi security: ${e.message}")
            false
        }
    }

    companion object {
        private const val TAG = "NetworkSecurityChecker"
    }
}
