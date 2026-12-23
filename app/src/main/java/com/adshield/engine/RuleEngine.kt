package com.adshield.engine

import java.util.regex.PatternSyntaxException

/**
 * محرك المطابقة. يعمل على "لقطة" غير قابلة للتعديل تُستبدل ذرّياً عند إعادة التحميل،
 * فلا حاجة لأقفال في مسار القراءة (خيوط الـ VPN).
 *
 * ترتيب الأسبقية: السماح (نطاق ثم نمط) ← الحجب (نطاق ثم نمط) ← غير محجوب.
 * مطابقة النطاق تشمل لواحقه: القاعدة example.com تحجب a.b.example.com أيضاً.
 */
class RuleEngine {

    enum class Reason { NONE, ALLOWLIST, BLOCK_DOMAIN, BLOCK_PATTERN }

    data class Decision(val blocked: Boolean, val reason: Reason, val rule: String? = null)

    /** مدخلات التحميل: قوائم نصية جاهزة من قاعدة البيانات. */
    class RuleSet(
        val blockDomains: Collection<String> = emptyList(),
        val allowDomains: Collection<String> = emptyList(),
        val blockWildcards: Collection<String> = emptyList(),
        val allowWildcards: Collection<String> = emptyList(),
        val blockRegex: Collection<String> = emptyList(),
        val allowRegex: Collection<String> = emptyList()
    )

    data class LoadStats(val domains: Int, val patterns: Int, val skipped: Int)

    private class CompiledPattern(val source: String, val regex: Regex, val fullMatch: Boolean) {
        fun matches(d: String) = if (fullMatch) regex.matches(d) else regex.containsMatchIn(d)
    }

    private class Snapshot(
        val blockDomains: HashSet<String>,
        val allowDomains: HashSet<String>,
        val blockPatterns: List<CompiledPattern>,
        val allowPatterns: List<CompiledPattern>
    ) {
        /** ذاكرة مؤقتة LRU لكل لقطة، فلا تبقى قرارات قديمة بعد التحديث. */
        val cache = object : LinkedHashMap<String, Decision>(1024, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Decision>?) = size > CACHE_SIZE
        }
    }

    @Volatile
    private var snapshot = Snapshot(HashSet(), HashSet(), emptyList(), emptyList())

    /** يبني لقطة جديدة ويستبدل بها القديمة. */
    fun load(rules: RuleSet): LoadStats {
        var skipped = 0
        fun domains(src: Collection<String>): HashSet<String> {
            val out = HashSet<String>(src.size * 2)
            for (raw in src) {
                val d = normalize(raw).removePrefix("*.")
                if (d.isEmpty() || !d.contains('.')) skipped++ else out.add(d)
            }
            return out
        }

        fun patterns(wild: Collection<String>, rx: Collection<String>): List<CompiledPattern> {
            val out = ArrayList<CompiledPattern>(wild.size + rx.size)
            for (w in wild) {
                val n = normalize(w)
                if (n.isNotEmpty()) out.add(CompiledPattern(n, wildcardToRegex(n), true))
            }
            for (r in rx) {
                try {
                    out.add(CompiledPattern(r, Regex(r, RegexOption.IGNORE_CASE), false))
                } catch (_: PatternSyntaxException) {
                    skipped++
                }
            }
            return out
        }

        val s = Snapshot(
            blockDomains = domains(rules.blockDomains),
            allowDomains = domains(rules.allowDomains),
            blockPatterns = patterns(rules.blockWildcards, rules.blockRegex),
            allowPatterns = patterns(rules.allowWildcards, rules.allowRegex)
        )
        snapshot = s
        return LoadStats(s.blockDomains.size + s.allowDomains.size, s.blockPatterns.size + s.allowPatterns.size, skipped)
    }

    /** القرار لنطاق واحد. آمن للاستدعاء من أي خيط. */
    fun evaluate(domain: String): Decision {
        val d = normalize(domain)
        if (d.isEmpty()) return NONE
        val s = snapshot
        synchronized(s.cache) { s.cache[d] }?.let { return it }
        val r = compute(s, d)
        synchronized(s.cache) { s.cache[d] = r }
        return r
    }

    private fun compute(s: Snapshot, d: String): Decision {
        matchSuffix(s.allowDomains, d)?.let { return Decision(false, Reason.ALLOWLIST, it) }
        s.allowPatterns.firstOrNull { it.matches(d) }?.let { return Decision(false, Reason.ALLOWLIST, it.source) }
        matchSuffix(s.blockDomains, d)?.let { return Decision(true, Reason.BLOCK_DOMAIN, it) }
        s.blockPatterns.firstOrNull { it.matches(d) }?.let { return Decision(true, Reason.BLOCK_PATTERN, it.source) }
        return NONE
    }

    companion object {
        private const val CACHE_SIZE = 4096
        private val NONE = Decision(false, Reason.NONE)

        /** توحيد الشكل: بلا مسافات ولا نقطة أخيرة وبأحرف صغيرة. */
        fun normalize(domain: String): String = domain.trim().trimEnd('.').lowercase()

        /** يبحث عن النطاق ولواحقه (دون أن يطابق TLD منفرداً مثل "com"). */
        internal fun matchSuffix(set: Set<String>, domain: String): String? {
            var cur = domain
            while (true) {
                if (cur in set) return cur
                val i = cur.indexOf('.')
                if (i < 0) return null
                cur = cur.substring(i + 1)
                if (cur.indexOf('.') < 0) return null
            }
        }

        /** تحويل نمط بنجمة (*) إلى تعبير نمطي مطابق للنص كاملاً. */
        fun wildcardToRegex(pattern: String): Regex =
            Regex(pattern.split("*").joinToString(".*") { Regex.escape(it) }, RegexOption.IGNORE_CASE)
    }
}
