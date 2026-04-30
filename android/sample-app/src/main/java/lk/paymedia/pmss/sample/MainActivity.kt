/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS Sample Application
 *
 * This file demonstrates Activity lifecycle integration and
 * real-time threat monitoring via the onThreat callback.
 * Audit reviewers: see onResume/onPause/onDestroy forwarding below.
 */

package lk.paymedia.pmss.sample

import android.os.Bundle
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import lk.paymedia.pmss.core.PMSS
import lk.paymedia.pmss.core.models.RiskLevel
import lk.paymedia.pmss.core.models.ThreatEvent
import lk.paymedia.pmss.sample.databinding.ActivityMainBinding
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Sample Activity demonstrating PMSS integration points.
 *
 * Key integration requirements for every Activity:
 * - Forward [onResume] → [PMSS.onResume] (activates overlay/tapjacking protection)
 * - Forward [onPause] → [PMSS.onPause]
 * - Forward [onDestroy] → [PMSS.onDestroy] (removes secure window flags)
 *
 * The risk score and threat log demonstrate real-time monitoring.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private val threatLog = CopyOnWriteArrayList<String>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupThreatCallback()
        updateRiskDisplay()

        binding.btnRefreshScore.setOnClickListener {
            updateRiskDisplay()
            Toast.makeText(this, "Risk score refreshed", Toast.LENGTH_SHORT).show()
        }

        binding.btnClearLog.setOnClickListener {
            threatLog.clear()
            binding.tvThreatLog.text = "No threats detected yet."
        }
    }

    // REQUIRED: Forward Activity lifecycle to PMSS.
    // onResume enables overlay/tapjacking protection (secure window flags)
    // and triggers an immediate detection scan.
    override fun onResume() {
        super.onResume()
        PMSS.onResume(this)
        updateRiskDisplay()
    }

    // REQUIRED: Forward onPause to PMSS.
    // Secure window flags remain active to prevent recent-apps screenshots.
    override fun onPause() {
        super.onPause()
        PMSS.onPause(this)
    }

    // REQUIRED: Forward onDestroy to PMSS.
    // Removes secure window flags and cleans up activity-scoped resources.
    override fun onDestroy() {
        super.onDestroy()
        PMSS.onDestroy(this)
    }

    /**
     * Wraps the global onThreat callback to also update this Activity's UI.
     *
     * The onThreat callback set in SampleApplication handles logging.
     * Here we chain an additional handler for live UI updates.
     */
    private fun setupThreatCallback() {
        val originalCallback = PMSS.getConfig().onThreat
        PMSS.getConfig().onThreat = { event: ThreatEvent ->
            // Invoke the original logging callback first
            originalCallback?.invoke(event)
            // Then update UI with the new threat
            onThreatDetected(event)
        }
    }

    private fun onThreatDetected(event: ThreatEvent) {
        val time = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        val entry = "[$time] ${event.threatClass} (${event.severity}) -> ${event.actionTaken}" +
            if (event.offenderPkg != null) " [${event.offenderPkg}]" else ""

        threatLog.add(0, entry)
        if (threatLog.size > 50) {
            threatLog.removeAt(threatLog.size - 1)
        }

        scope.launch {
            binding.tvThreatLog.text = threatLog.joinToString("\n")
            updateRiskDisplay()
        }
    }

    /**
     * Queries the current session risk score and updates the display.
     *
     * Risk score: 0-100 (100 = fully trusted, 0 = critical threats detected).
     * Risk level: TRUSTED (85-100), MODERATE (65-84), LOW (40-64), UNTRUSTED (0-39).
     * Pending events: count of events queued locally (relevant in offline mode).
     */
    private fun updateRiskDisplay() {
        scope.launch {
            val riskScore = withContext(Dispatchers.Default) {
                PMSS.getSessionRiskScore()
            }
            val riskLevel = RiskLevel.fromScore(riskScore)
            val pendingEvents = PMSS.getEventReporter().pendingEventCount()

            binding.tvRiskScore.text = riskScore.toString()
            binding.tvRiskLevel.text = riskLevel.name

            val color = when (riskLevel) {
                RiskLevel.TRUSTED -> 0xFF4CAF50.toInt()    // Green
                RiskLevel.MODERATE -> 0xFFFF9800.toInt()   // Orange
                RiskLevel.LOW -> 0xFFFF5722.toInt()        // Deep orange
                RiskLevel.UNTRUSTED -> 0xFFF44336.toInt()  // Red
            }
            binding.tvRiskScore.setTextColor(color)
            binding.tvRiskLevel.setTextColor(color)
            binding.tvPendingEvents.text = "Queued events: $pendingEvents"
        }
    }
}
