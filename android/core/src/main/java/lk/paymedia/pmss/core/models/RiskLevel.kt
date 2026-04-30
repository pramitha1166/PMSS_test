/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.models

import com.squareup.moshi.Json

/**
 * Risk-level classifications for the current session, derived from
 * aggregated threat data and real-time risk scoring.
 *
 * Each level maps to a score range (0-100) where higher scores
 * indicate a more trustworthy session.
 *
 * @property minScore Inclusive lower bound of the score range.
 * @property maxScore Inclusive upper bound of the score range.
 */
enum class RiskLevel(val minScore: Int, val maxScore: Int) {

    /**
     * Session is trusted. Score range: 85-100.
     * All security checks passed; full functionality available.
     */
    @Json(name = "trusted")
    TRUSTED(minScore = 85, maxScore = 100),

    /**
     * Session has moderate risk. Score range: 65-84.
     * Minor concerns detected; some features may be restricted.
     */
    @Json(name = "moderate")
    MODERATE(minScore = 65, maxScore = 84),

    /**
     * Session has low trust. Score range: 40-64.
     * Significant concerns detected; sensitive operations should be blocked.
     */
    @Json(name = "low")
    LOW(minScore = 40, maxScore = 64),

    /**
     * Session is untrusted. Score range: 0-39.
     * Critical threats detected; session should be terminated or heavily restricted.
     */
    @Json(name = "untrusted")
    UNTRUSTED(minScore = 0, maxScore = 39);

    companion object {

        /**
         * Determines the [RiskLevel] for a given numeric score.
         *
         * @param score A risk score in the range 0-100.
         * @return The corresponding [RiskLevel].
         * @throws IllegalArgumentException if the score is outside the 0-100 range.
         */
        fun fromScore(score: Int): RiskLevel {
            require(score in 0..100) { "Risk score must be between 0 and 100, was: $score" }
            return entries.first { score in it.minScore..it.maxScore }
        }
    }
}
