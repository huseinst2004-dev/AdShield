package com.adshield.engine

import com.adshield.data.AppSettings
import com.adshield.engine.AutoLearnPolicy.Verdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** اختبار الاستدلال وقواعد قرار التحديث التلقائي. */
class AutoLearnTest {

    private val defaults = AppSettings() // auto=70, suggest=40, minHits=2

    // ───────── AdHeuristics ─────────
    @Test fun safelistedDomainsScoreZero() {
        assertEquals(0, AdHeuristics.evaluate("ads.google.com", 100).score)
        assertEquals(0, AdHeuristics.evaluate("metrics.microsoft.com", 100).score)
    }

    @Test fun knownSdkScoresHighEnoughForAutoBlock() {
        val s = AdHeuristics.evaluate("ms.applovin.com", 2)
        assertTrue(s.score >= defaults.autoThreshold)
    }

    @Test fun singleStrongTokenIsSuggestionOnly() {
        val s = AdHeuristics.evaluate("ads.example.com", 2)
        assertTrue(s.score >= defaults.suggestThreshold && s.score < defaults.autoThreshold)
    }

    @Test fun singleWeakTokenIsIgnored() {
        assertTrue(AdHeuristics.evaluate("metrics.example.com", 3).score < defaults.suggestThreshold)
        assertTrue(AdHeuristics.evaluate("tracking.shipper.com", 3).score < defaults.suggestThreshold)
    }

    @Test fun strongPlusWeakReachesAutoBlock() {
        assertTrue(AdHeuristics.evaluate("ads.tracker.example.com", 2).score >= 60)
        assertTrue(AdHeuristics.evaluate("ad-tracker.ads.example.com", 5).score >= defaults.autoThreshold)
    }

    @Test fun numberedAdServerPattern() {
        assertTrue(AdHeuristics.evaluate("ad12.example.com", 2).score >= 25)
    }

    @Test fun ordinaryDomainsScoreZero() {
        assertEquals(0, AdHeuristics.evaluate("www.example.com", 50).score)
        assertEquals(0, AdHeuristics.evaluate("badge.example.com", 50).score) // "ad" داخل كلمة لا تُحتسب
    }

    @Test fun hitsOnlyBoostExistingSignal() {
        val low = AdHeuristics.evaluate("ads.example.com", 2).score
        val high = AdHeuristics.evaluate("ads.example.com", 50).score
        assertTrue(high > low)
    }

    // ───────── AutoLearnPolicy ─────────
    @Test fun alreadyBlockedIsCovered() {
        assertEquals(Verdict.COVERED, AutoLearnPolicy.decide(0, 1, true, defaults))
    }

    @Test fun belowMinHitsIsIgnoredEvenIfScoreHigh() {
        assertEquals(Verdict.IGNORE, AutoLearnPolicy.decide(95, 1, false, defaults))
    }

    @Test fun highScoreAutoBlocksWhenEnabled() {
        assertEquals(Verdict.AUTO_BLOCK, AutoLearnPolicy.decide(75, 3, false, defaults))
    }

    @Test fun highScoreOnlySuggestsWhenAutoLearnOff() {
        assertEquals(Verdict.SUGGEST, AutoLearnPolicy.decide(75, 3, false, defaults.copy(autoLearn = false)))
    }

    @Test fun mediumScoreSuggestsAndLowIgnores() {
        assertEquals(Verdict.SUGGEST, AutoLearnPolicy.decide(45, 3, false, defaults))
        assertEquals(Verdict.IGNORE, AutoLearnPolicy.decide(39, 3, false, defaults))
    }

    @Test fun thresholdsAreInclusive() {
        assertEquals(Verdict.AUTO_BLOCK, AutoLearnPolicy.decide(70, 2, false, defaults))
        assertEquals(Verdict.SUGGEST, AutoLearnPolicy.decide(40, 2, false, defaults))
    }
}
