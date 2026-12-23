package com.adshield.engine

import com.adshield.data.RuleAction
import com.adshield.data.RuleType

/**
 * محلل صيغ القوائم الشائعة (يكتشف الصيغة سطراً بسطر):
 *  - hosts:     0.0.0.0 ads.example.com
 *  - domains:   ads.example.com   أو   *.example.com
 *  - adblock:   ||ads.example.com^   و   @@||safe.example.com^  (للسماح)
 *  - regex:     /^ads[0-9]+\.example\.com$/
 * القواعد التي لا يمكن تطبيقها على مستوى DNS (مسارات، خيارات مثل $script) تُتجاهل.
 */
object ListParser {

    data class Parsed(val pattern: String, val type: String, val action: String)

    private val ipRegex = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
    private val domainRegex = Regex("^[a-z0-9_*]([a-z0-9_*.-]*[a-z0-9_*])?$")
    private val whitespace = Regex("\\s+")
    private val hostsIps = setOf("0.0.0.0", "127.0.0.1", "127.0.1.1", "::", "::1", "0")
    private val ignoredHosts = setOf(
        "localhost", "localhost.localdomain", "local", "broadcasthost",
        "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
        "ip6-allnodes", "ip6-allrouters", "ip6-allhosts"
    )

    fun parse(lines: Sequence<String>): Sequence<Parsed> = lines.mapNotNull { parseLine(it) }

    fun parseLine(raw: String): Parsed? {
        var line = raw.trim()
        if (line.isEmpty() || line[0] == '#' || line[0] == '!' || line[0] == '[') return null

        // تعبير نمطي كامل بين شرطتين مائلتين
        if (line.length > 2 && line.startsWith("/") && line.endsWith("/")) {
            return Parsed(line.substring(1, line.length - 1), RuleType.REGEX, RuleAction.BLOCK)
        }

        var action = RuleAction.BLOCK
        if (line.startsWith("@@")) {
            action = RuleAction.ALLOW
            line = line.substring(2)
        }

        if (line.startsWith("||")) {
            var body = line.substring(2)
            val dollar = body.indexOf('$')
            if (dollar >= 0) {
                val opts = body.substring(dollar + 1)
                body = body.substring(0, dollar)
                if (opts.split(',').any { it != "important" }) return null // خيار لا يُطبَّق على DNS
            }
            if (body.endsWith("^")) body = body.dropLast(1)
            return domainParsed(body, action)
        }
        if (action == RuleAction.ALLOW) return null

        // صيغ hosts/domains: نحذف التعليق الملحق بالسطر
        val hash = line.indexOf('#')
        if (hash > 0) line = line.substring(0, hash).trim()
        val tokens = line.split(whitespace)
        return when {
            tokens.size >= 2 && tokens[0] in hostsIps -> {
                val host = tokens[1].lowercase()
                if (host in ignoredHosts) null else domainParsed(host, RuleAction.BLOCK)
            }
            tokens.size == 1 -> domainParsed(tokens[0], RuleAction.BLOCK)
            else -> null
        }
    }

    private fun domainParsed(input: String, action: String): Parsed? {
        val d = input.trim().trimEnd('.').lowercase()
        if (d.length > 253 || !d.contains('.') || ipRegex.matches(d) || !domainRegex.matches(d)) return null
        return when {
            d.startsWith("*.") && d.indexOf('*', 1) < 0 -> Parsed(d.substring(2), RuleType.DOMAIN, action)
            d.contains('*') -> Parsed(d, RuleType.WILDCARD, action)
            else -> Parsed(d, RuleType.DOMAIN, action)
        }
    }
}
