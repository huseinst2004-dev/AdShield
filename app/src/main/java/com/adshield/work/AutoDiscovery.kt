package com.adshield.work

import com.adshield.AppGraph
import com.adshield.data.BlockedRule
import com.adshield.data.CandidateStatus
import com.adshield.data.RuleOrigin
import com.adshield.engine.AdHeuristics
import com.adshield.engine.AutoLearnPolicy
import com.adshield.engine.RuleEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * منطق الاكتشاف التلقائي (يستدعيه [AutoDiscoveryWorker] وزر التحديث اليدوي).
 *
 * لكل نطاق مرصود وغير مصنّف:
 *  1. إن صار محجوباً بقائمة خارجية ← COVERED (تصنيف عبر القوائم).
 *  2. إن كان في قائمة السماح ← REJECTED.
 *  3. غير ذلك ← درجة استدلالية ثم قرار [AutoLearnPolicy]:
 *     حجب تلقائي (قاعدة AUTO قابلة للتراجع) أو اقتراح أو تجاهل.
 */
object AutoDiscovery {
    private const val DAY_MS = 24L * 60 * 60 * 1000

    /** يرجع عدد القواعد التي أُضيفت تلقائياً. */
    suspend fun run(): Int = withContext(Dispatchers.IO) {
        val g = AppGraph
        val dao = g.db.dao()
        val settings = g.settings.current
        val newRules = ArrayList<BlockedRule>()

        for (c in dao.reviewable()) {
            val decision = g.engine.evaluate(c.domain)
            if (decision.reason == RuleEngine.Reason.ALLOWLIST) {
                dao.setCandidateStatus(c.domain, CandidateStatus.REJECTED)
                continue
            }
            val score = AdHeuristics.evaluate(c.domain, c.hits)
            val reasons = score.reasons.joinToString("، ")
            when (AutoLearnPolicy.decide(score.score, c.hits, decision.blocked, settings)) {
                AutoLearnPolicy.Verdict.COVERED ->
                    dao.updateCandidate(c.domain, score.score, CandidateStatus.COVERED, "محجوب بقائمة: ${decision.rule}")
                AutoLearnPolicy.Verdict.AUTO_BLOCK -> {
                    newRules.add(BlockedRule(pattern = c.domain, origin = RuleOrigin.AUTO))
                    dao.updateCandidate(c.domain, score.score, CandidateStatus.AUTO_BLOCKED, reasons)
                }
                AutoLearnPolicy.Verdict.SUGGEST ->
                    dao.updateCandidate(c.domain, score.score, CandidateStatus.SUGGESTED, reasons)
                AutoLearnPolicy.Verdict.IGNORE ->
                    dao.updateCandidate(c.domain, score.score, c.status, reasons)
            }
        }

        if (newRules.isNotEmpty()) {
            dao.insertRules(newRules)
            g.repo.rebuildEngine() // تسري القواعد الجديدة فوراً على الـ VPN الجاري
        }
        dao.pruneCandidates(System.currentTimeMillis() - 7 * DAY_MS, 2)
        newRules.size
    }
}
