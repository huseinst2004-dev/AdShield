package com.adshield.engine

import com.adshield.data.RuleAction
import com.adshield.data.RuleType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ListParserTest {

    private fun p(line: String) = ListParser.parseLine(line)

    @Test fun hostsLine() {
        assertEquals(ListParser.Parsed("ads.example.com", RuleType.DOMAIN, RuleAction.BLOCK), p("0.0.0.0 ads.example.com"))
        assertEquals("a.b.com", p("127.0.0.1   A.B.com   # تعليق")?.pattern)
    }

    @Test fun hostsBoilerplateIsIgnored() {
        assertNull(p("127.0.0.1 localhost"))
        assertNull(p("::1 ip6-localhost"))
        assertNull(p("0.0.0.0 0.0.0.0"))
    }

    @Test fun commentsAndBlankLines() {
        assertNull(p("# comment"))
        assertNull(p("! adblock comment"))
        assertNull(p("[Adblock Plus 2.0]"))
        assertNull(p("   "))
    }

    @Test fun plainDomainAndWildcard() {
        assertEquals(RuleType.DOMAIN, p("tracker.net")?.type)
        assertEquals(ListParser.Parsed("example.org", RuleType.DOMAIN, RuleAction.BLOCK), p("*.example.org"))
        assertEquals(ListParser.Parsed("ad*.example.org", RuleType.WILDCARD, RuleAction.BLOCK), p("ad*.example.org"))
    }

    @Test fun ipAddressAloneIsRejected() {
        assertNull(p("192.168.1.1"))
    }

    @Test fun adblockBlockAndAllow() {
        assertEquals(ListParser.Parsed("ads.example.com", RuleType.DOMAIN, RuleAction.BLOCK), p("||ads.example.com^"))
        assertEquals(ListParser.Parsed("safe.example.com", RuleType.DOMAIN, RuleAction.ALLOW), p("@@||safe.example.com^"))
        assertEquals("ads.example.com", p("||ads.example.com^\$important")?.pattern)
    }

    @Test fun adblockRulesThatDnsCannotHonourAreSkipped() {
        assertNull(p("||example.com/banner/*"))
        assertNull(p("||example.com^\$script,third-party"))
    }

    @Test fun regexLine() {
        assertEquals(ListParser.Parsed("^ads[0-9]+\\.x\\.com$", RuleType.REGEX, RuleAction.BLOCK), p("/^ads[0-9]+\\.x\\.com$/"))
    }

    @Test fun parseSequenceFiltersInvalid() {
        val out = ListParser.parse(sequenceOf("# h", "0.0.0.0 a.com", "garbage with spaces", "||b.com^")).toList()
        assertEquals(listOf("a.com", "b.com"), out.map { it.pattern })
    }
}
