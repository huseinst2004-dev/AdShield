package com.adshield.data

import androidx.room.withTransaction
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentLinkedQueue

/**
 * يجمع أحداث DNS في الذاكرة ويكتبها دفعات كل بضع ثوانٍ (كتابة قاعدة البيانات
 * لكل استعلام ستخنق خيوط الـ VPN). كل شيء يبقى محلياً على الجهاز.
 */
class QueryRecorder(
    private val db: AppDatabase,
    scope: CoroutineScope,
    private val labelOf: (String) -> String
) {
    class Event(
        val ts: Long,
        val domain: String,
        val pkg: String?,
        val blocked: Boolean,
        val reason: String,
        /** هل يدخل النطاق في مادة التعلم التلقائي؟ */
        val observe: Boolean
    )

    private val queue = ConcurrentLinkedQueue<Event>()

    init {
        scope.launch {
            while (isActive) {
                delay(FLUSH_MS)
                runCatching { flush() }
            }
        }
    }

    fun record(e: Event) {
        queue.add(e)
        if (queue.size > MAX_QUEUE) queue.poll() // حماية الذاكرة عند الفيضان
    }

    suspend fun flush() {
        val batch = ArrayList<Event>()
        while (true) batch.add(queue.poll() ?: break)
        if (batch.isEmpty()) return
        val dao = db.dao()

        db.withTransaction {
            dao.insertLogs(batch.map { DnsLogEntry(ts = it.ts, domain = it.domain, packageName = it.pkg, blocked = it.blocked, reason = it.reason) })

            // النطاقات المرصودة: إدراج أو زيادة العدّاد
            batch.filter { it.observe }.groupBy { it.domain }.forEach { (domain, evs) ->
                val pkg = evs.firstNotNullOfOrNull { it.pkg }
                val first = evs.minOf { it.ts }
                val last = evs.maxOf { it.ts }
                val inserted = dao.insertCandidate(
                    ObservedCandidate(domain = domain, hits = evs.size, firstSeen = first, lastSeen = last, topPackage = pkg)
                )
                if (inserted == -1L) dao.bumpCandidate(domain, evs.size, last, pkg)
            }

            // إحصاءات التطبيقات
            batch.groupBy { it.pkg ?: UNKNOWN_PKG }.forEach { (pkg, evs) ->
                val last = evs.maxOf { it.ts }
                dao.insertAppStat(AppStat(pkg, if (pkg == UNKNOWN_PKG) "غير معروف" else labelOf(pkg), 0, 0, last))
                dao.bumpAppStat(pkg, evs.size, evs.count { it.blocked }, last)
            }
        }
        dao.pruneLog(LOG_KEEP)
    }

    companion object {
        const val UNKNOWN_PKG = "unknown"
        private const val FLUSH_MS = 3000L
        private const val MAX_QUEUE = 5000
        private const val LOG_KEEP = 1000
    }
}
