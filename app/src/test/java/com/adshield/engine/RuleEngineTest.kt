package com.adshield.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RuleEngineTest {

    private fun engine(
        block: List<String> = emptyList(), allow: List<String> = emptyList(),
        wild: List<String> = emptyList(), allowWild: List<String> = emptyList(),
        regex: List<String> = emptyList()
    ) = RuleEngine().apply {
        load(RuleEngine.RuleSet(
            blockDomains = block, allowDomains = allow, blockWildcards = wild,
            allowWildcards = allowWild, blockRegex = regex
        ))
    }

    @Test fun exactDomainIsBlocked() {
        val d = engine(block = listOf("ads.example.com")).evaluate("ads.example.com")
        assertTrue(d.blocked)
        assertEquals(RuleEngine.Reason.BLOCK_DOMAIN, d.reason)
    }

    @Test fun subdomainsOfBlockedDomainAreBlocked() {
        val e = engine(block = listOf("tracker.net"))
        assertTrue(e.evaluate("a.b.tracker.net").blocked)
        assertFalse(e.evaluate("nottracker.net").blocked) // ليست لاحقة بحدود النقطة
    }

    @Test fun parentIsNotBlockedByChildRule() {
        assertFalse(engine(block = listOf("ads.example.com")).evaluate("example.com").blocked)
    }

    @Test fun allowlistBeatsBlocklist() {
        val e = engine(block = listOf("example.com"), allow = listOf("safe.example.com"))
        assertTrue(e.evaluate("ads.example.com").blocked)
        val d = e.evaluate("api.safe.example.com")
        assertFalse(d.blocked)
        assertEquals(RuleEngine.Reason.ALLOWLIST, d.reason)
    }

    @Test fun normalizationHandlesCaseAndTrailingDot() {
        assertTrue(engine(block = listOf("Ads.Example.COM.")).evaluate("ADS.example.com.").blocked)
    }

    @Test fun wildcardRuleMatchesWholeName() {
        val e = engine(wild = listOf("ad*.tracker.net"))
        assertTrue(e.evaluate("ads1.tracker.net").blocked)
        assertFalse(e.evaluate("x.ads1.tracker.net").blocked) // مطابقة كاملة للنص
        assertFalse(e.evaluate("bad.tracker.net.evil.com").blocked)
    }

    @Test fun wildcardAllowOverridesDomainBlock() {
        val e = engine(block = listOf("example.com"), allowWild = listOf("cdn*.example.com"))
        assertFalse(e.evaluate("cdn7.example.com").blocked)
    }

    @Test fun regexRuleMatchesAndInvalidRegexIsSkipped() {
        val e = RuleEngine()
        val stats = e.load(RuleEngine.RuleSet(blockRegex = listOf("^ads[0-9]+\\.example\\.com$", "([unclosed")))
        assertEquals(1, stats.skipped)
        assertTrue(e.evaluate("ads42.example.com").blocked)
        assertFalse(e.evaluate("ads.example.com").blocked)
    }

    @Test fun tldOnlyRuleNeverMatches() {
        val e = engine(block = listOf("com"))
        assertFalse(e.evaluate("example.com").blocked)
    }

    @Test fun leadingWildcardDomainRuleBecomesSuffix() {
        assertTrue(engine(block = listOf("*.adnet.io")).evaluate("x.adnet.io").blocked)
    }

    @Test fun reloadReplacesRulesAndDropsCache() {
        val e = engine(block = listOf("ads.example.com"))
        assertTrue(e.evaluate("ads.example.com").blocked)
        e.load(RuleEngine.RuleSet())
        assertFalse(e.evaluate("ads.example.com").blocked)
    }

    @Test fun emptyDomainIsNotBlocked() {
        assertFalse(engine(block = listOf("a.com")).evaluate("").blocked)
    }
}
