package com.adshield.data

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

/** أنواع القواعد. تُخزَّن كنصوص لتفادي TypeConverters. */
object RuleType {
    const val DOMAIN = "DOMAIN"     // نطاق + كل نطاقاته الفرعية
    const val WILDCARD = "WILDCARD" // مثل ad*.tracker.net
    const val REGEX = "REGEX"
}

object RuleAction {
    const val BLOCK = "BLOCK"
    const val ALLOW = "ALLOW"
}

/** مصدر القاعدة: قائمة خارجية / المستخدم / التعلم التلقائي / البذرة المدمجة. */
object RuleOrigin {
    const val LIST = "LIST"
    const val USER = "USER"
    const val AUTO = "AUTO"
    const val BUILTIN = "BUILTIN"
}

/** دورة حياة النطاق المرصود. */
object CandidateStatus {
    const val NEW = "NEW"                   // رُصد ولم يُقيَّم بعد
    const val SUGGESTED = "SUGGESTED"       // درجة متوسطة: اقتراح للمستخدم
    const val AUTO_BLOCKED = "AUTO_BLOCKED" // أُضيف تلقائياً (قابل للتراجع)
    const val APPROVED = "APPROVED"         // ثبّته المستخدم
    const val REJECTED = "REJECTED"         // رفضه المستخدم: لن يُقترح ثانية
    const val COVERED = "COVERED"           // صار محجوباً بقائمة خارجية
}

/**
 * قاعدة حجب/سماح. sourceId = 0 يعني: ليست من قائمة خارجية.
 * الفهرس الفريد يمنع تكرار القاعدة نفسها داخل المصدر نفسه.
 */
@Entity(
    tableName = "blocked_rule",
    indices = [Index(value = ["pattern", "action", "sourceId"], unique = true), Index("sourceId")]
)
data class BlockedRule(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val pattern: String,
    val type: String = RuleType.DOMAIN,
    val action: String = RuleAction.BLOCK,
    val origin: String,
    val sourceId: Long = 0,
    val enabled: Boolean = true,
    val pinned: Boolean = false,
    val createdAt: Long = System.currentTimeMillis()
)

/** قائمة اشتراك خارجية (hosts / domains / adblock). url فارغ = قائمة محلية. */
@Entity(tableName = "filter_source")
data class FilterSource(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val name: String,
    val url: String,
    val enabled: Boolean = true,
    val lastUpdated: Long = 0,
    val ruleCount: Int = 0,
    val lastError: String? = null,
    val builtIn: Boolean = false
)

/** نطاق رُصد في استعلامات DNS المسموحة، مادة للتعلم التلقائي. */
@Entity(tableName = "observed_candidate")
data class ObservedCandidate(
    @PrimaryKey val domain: String,
    val hits: Int,
    val firstSeen: Long,
    val lastSeen: Long,
    val score: Int = 0,
    val status: String = CandidateStatus.NEW,
    val reasons: String = "",
    val topPackage: String? = null
)

/** إحصاءات لكل تطبيق. */
@Entity(tableName = "app_stat")
data class AppStat(
    @PrimaryKey val packageName: String,
    val label: String,
    val total: Int,
    val blocked: Int,
    val lastSeen: Long
)

/** سجل مباشر (يُقتصّ إلى آخر ~1000 سجل). */
@Entity(tableName = "dns_log")
data class DnsLogEntry(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val ts: Long,
    val domain: String,
    val packageName: String?,
    val blocked: Boolean,
    val reason: String
)
