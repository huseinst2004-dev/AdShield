package com.adshield.engine

import com.adshield.data.AppSettings

/** قاعدة القرار للتحديث التلقائي. دالة نقية لتسهل الاختبار. */
object AutoLearnPolicy {

    enum class Verdict { AUTO_BLOCK, SUGGEST, IGNORE, COVERED }

    /**
     * @param score درجة [AdHeuristics]
     * @param hits عدد مرات رصد النطاق
     * @param alreadyBlocked هل يحجبه المحرك الآن (قائمة خارجية حدّثت لاحقاً)؟
     */
    fun decide(score: Int, hits: Int, alreadyBlocked: Boolean, s: AppSettings): Verdict {
        if (alreadyBlocked) return Verdict.COVERED
        if (hits < s.minHits) return Verdict.IGNORE
        return when {
            s.autoLearn && score >= s.autoThreshold -> Verdict.AUTO_BLOCK
            score >= s.suggestThreshold -> Verdict.SUGGEST
            else -> Verdict.IGNORE
        }
    }
}
