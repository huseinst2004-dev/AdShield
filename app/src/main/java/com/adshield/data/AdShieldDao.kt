package com.adshield.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Update
import kotlinx.coroutines.flow.Flow

@Dao
interface AdShieldDao {

    // ───────── القواعد ─────────
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertRules(rules: List<BlockedRule>): List<Long>

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertRule(rule: BlockedRule): Long

    @Query("DELETE FROM blocked_rule WHERE sourceId = :sourceId")
    suspend fun deleteRulesBySource(sourceId: Long)

    @Query("DELETE FROM blocked_rule WHERE id = :id")
    suspend fun deleteRule(id: Long)

    @Query("DELETE FROM blocked_rule WHERE pattern = :pattern AND origin = :origin AND action = :action")
    suspend fun deleteRuleByPattern(pattern: String, origin: String, action: String)

    /** أنماط القواعد الفعّالة فقط (قاعدة مفعّلة ومصدرها مفعّل أو محلي). */
    @Query(
        "SELECT pattern FROM blocked_rule WHERE type = :type AND action = :action AND enabled = 1 " +
            "AND (sourceId = 0 OR sourceId IN (SELECT id FROM filter_source WHERE enabled = 1))"
    )
    suspend fun activePatterns(type: String, action: String): List<String>

    @Query("SELECT * FROM blocked_rule WHERE pattern LIKE '%' || :q || '%' ORDER BY createdAt DESC, id DESC LIMIT 300")
    fun observeRules(q: String): Flow<List<BlockedRule>>

    @Query("SELECT COUNT(*) FROM blocked_rule WHERE enabled = 1")
    fun observeRuleCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM blocked_rule WHERE sourceId = :id")
    suspend fun countBySource(id: Long): Int

    @Query("SELECT * FROM blocked_rule WHERE origin IN ('USER','AUTO')")
    suspend fun userAndAutoRules(): List<BlockedRule>

    // ───────── مصادر القوائم ─────────
    @Query("SELECT * FROM filter_source ORDER BY id")
    fun observeSources(): Flow<List<FilterSource>>

    @Query("SELECT * FROM filter_source WHERE enabled = 1 AND url != ''")
    suspend fun enabledRemoteSources(): List<FilterSource>

    @Query("SELECT COUNT(*) FROM filter_source")
    suspend fun sourceCount(): Int

    @Insert
    suspend fun insertSource(source: FilterSource): Long

    @Update
    suspend fun updateSource(source: FilterSource)

    @Query("UPDATE filter_source SET enabled = :enabled WHERE id = :id")
    suspend fun setSourceEnabled(id: Long, enabled: Boolean)

    @Query("DELETE FROM filter_source WHERE id = :id")
    suspend fun deleteSource(id: Long)

    // ───────── النطاقات المرصودة ─────────
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertCandidate(c: ObservedCandidate): Long

    @Query("UPDATE observed_candidate SET hits = hits + :n, lastSeen = :t, topPackage = COALESCE(:pkg, topPackage) WHERE domain = :d")
    suspend fun bumpCandidate(d: String, n: Int, t: Long, pkg: String?)

    @Query("SELECT * FROM observed_candidate WHERE status IN ('NEW','SUGGESTED') ORDER BY hits DESC LIMIT 2000")
    suspend fun reviewable(): List<ObservedCandidate>

    @Query("UPDATE observed_candidate SET score = :score, status = :status, reasons = :reasons WHERE domain = :d")
    suspend fun updateCandidate(d: String, score: Int, status: String, reasons: String)

    @Query("UPDATE observed_candidate SET status = :status WHERE domain = :d")
    suspend fun setCandidateStatus(d: String, status: String)

    @Query(
        "SELECT * FROM observed_candidate WHERE status IN ('SUGGESTED','AUTO_BLOCKED') " +
            "ORDER BY CASE status WHEN 'SUGGESTED' THEN 0 ELSE 1 END, score DESC, hits DESC LIMIT 100"
    )
    fun observeCandidates(): Flow<List<ObservedCandidate>>

    /** حذف النطاقات القليلة التكرار القديمة لإبقاء الجدول صغيراً. */
    @Query("DELETE FROM observed_candidate WHERE status = 'NEW' AND lastSeen < :cutoff AND hits < :minHits")
    suspend fun pruneCandidates(cutoff: Long, minHits: Int)

    // ───────── إحصاءات التطبيقات ─────────
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertAppStat(s: AppStat): Long

    @Query("UPDATE app_stat SET total = total + :t, blocked = blocked + :b, lastSeen = :ts WHERE packageName = :p")
    suspend fun bumpAppStat(p: String, t: Int, b: Int, ts: Long)

    @Query("SELECT * FROM app_stat ORDER BY blocked DESC, total DESC LIMIT 20")
    fun observeTopApps(): Flow<List<AppStat>>

    @Query("SELECT COALESCE(SUM(total), 0) FROM app_stat")
    fun observeTotal(): Flow<Int>

    @Query("SELECT COALESCE(SUM(blocked), 0) FROM app_stat")
    fun observeBlocked(): Flow<Int>

    @Query("DELETE FROM app_stat")
    suspend fun clearStats()

    // ───────── السجل المباشر ─────────
    @Insert
    suspend fun insertLogs(list: List<DnsLogEntry>)

    @Query("SELECT * FROM dns_log ORDER BY id DESC LIMIT 300")
    fun observeLog(): Flow<List<DnsLogEntry>>

    @Query("DELETE FROM dns_log WHERE id <= (SELECT MAX(id) FROM dns_log) - :keep")
    suspend fun pruneLog(keep: Int)

    @Query("DELETE FROM dns_log")
    suspend fun clearLog()
}
