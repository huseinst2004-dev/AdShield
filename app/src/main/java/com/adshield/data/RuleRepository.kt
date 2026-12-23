package com.adshield.data

import androidx.room.withTransaction
import com.adshield.engine.ListParser
import com.adshield.engine.RuleEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/** نقطة واحدة لكل عمليات القواعد والقوائم، وتُبقي المحرك متزامناً مع قاعدة البيانات. */
class RuleRepository(
    private val db: AppDatabase,
    private val engine: RuleEngine,
    private val settings: SettingsStore
) {
    private val dao = db.dao()
    private val seedMutex = Mutex()

    // ───────────── التهيئة وبناء المحرك ─────────────

    /** يزرع المصادر الافتراضية والبذرة المدمجة مرة واحدة فقط. */
    suspend fun seedIfNeeded() = seedMutex.withLock {
        withContext(Dispatchers.IO) {
            // البذرة تُدرج في كل تشغيل (التكرار يُتجاهل) ليصل الجديد منها للتثبيتات القديمة
            dao.insertRules(
                (BuiltinSeed.domains + BuiltinSeed.dohHosts).map { BlockedRule(pattern = it, origin = RuleOrigin.BUILTIN) }
            )
            if (settings.current.seeded) return@withContext
            BuiltinSeed.sources.forEach { dao.insertSource(it.copy(builtIn = true)) }
            settings.update { it.copy(seeded = true) }
        }
    }

    /** يقرأ القواعد الفعّالة من القاعدة ويستبدل بها لقطة المحرك. */
    suspend fun rebuildEngine(): RuleEngine.LoadStats = withContext(Dispatchers.IO) {
        engine.load(
            RuleEngine.RuleSet(
                blockDomains = dao.activePatterns(RuleType.DOMAIN, RuleAction.BLOCK),
                allowDomains = dao.activePatterns(RuleType.DOMAIN, RuleAction.ALLOW),
                blockWildcards = dao.activePatterns(RuleType.WILDCARD, RuleAction.BLOCK),
                allowWildcards = dao.activePatterns(RuleType.WILDCARD, RuleAction.ALLOW),
                blockRegex = dao.activePatterns(RuleType.REGEX, RuleAction.BLOCK),
                allowRegex = dao.activePatterns(RuleType.REGEX, RuleAction.ALLOW)
            )
        )
    }

    // ───────────── مزامنة القوائم الخارجية ─────────────

    /** ينزّل قائمة واحدة ويستبدل قواعدها داخل معاملة واحدة. يرجع عدد القواعد. */
    suspend fun syncSource(src: FilterSource): Result<Int> = withContext(Dispatchers.IO) {
        runCatching {
            require(src.url.startsWith("https://")) { "يُسمح برابط HTTPS فقط" }
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(src.url).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 15_000
                    readTimeout = 30_000
                    useCaches = false
                    setRequestProperty("User-Agent", "AdShield/1.0")
                }
                check(conn.responseCode == 200) { "HTTP ${conn.responseCode}" }

                val rules = ArrayList<BlockedRule>()
                conn.inputStream.bufferedReader().useLines { lines ->
                    ListParser.parse(lines).take(MAX_RULES_PER_SOURCE).forEach {
                        rules.add(
                            BlockedRule(
                                pattern = it.pattern, type = it.type, action = it.action,
                                origin = RuleOrigin.LIST, sourceId = src.id
                            )
                        )
                    }
                }
                db.withTransaction {
                    dao.deleteRulesBySource(src.id)
                    rules.chunked(5000).forEach { dao.insertRules(it) }
                    dao.updateSource(
                        src.copy(lastUpdated = System.currentTimeMillis(), ruleCount = dao.countBySource(src.id), lastError = null)
                    )
                }
                rules.size
            } finally {
                conn?.disconnect()
            }
        }.onFailure { e ->
            dao.updateSource(src.copy(lastError = e.message ?: e.javaClass.simpleName))
        }
    }

    /** يزامن كل المصادر المفعّلة ثم يعيد بناء المحرك. (نجاح، فشل) */
    suspend fun syncAll(): Pair<Int, Int> {
        var ok = 0
        var fail = 0
        for (s in dao.enabledRemoteSources()) {
            if (syncSource(s).isSuccess) ok++ else fail++
        }
        rebuildEngine()
        return ok to fail
    }

    // ───────────── القواعد اليدوية والاستيراد/التصدير ─────────────

    /** يضيف قاعدة يدوية (نطاق أو wildcard أو regex أو سطراً بصيغة adblock). */
    suspend fun addUserRule(text: String, action: String): Boolean = withContext(Dispatchers.IO) {
        val parsed = ListParser.parseLine(text) ?: return@withContext false
        val finalAction = if (parsed.action == RuleAction.ALLOW) RuleAction.ALLOW else action
        dao.insertRule(
            BlockedRule(pattern = parsed.pattern, type = parsed.type, action = finalAction, origin = RuleOrigin.USER, pinned = true)
        )
        rebuildEngine()
        true
    }

    suspend fun deleteRule(id: Long) {
        dao.deleteRule(id)
        rebuildEngine()
    }

    suspend fun setSourceEnabled(id: Long, enabled: Boolean) {
        dao.setSourceEnabled(id, enabled)
        rebuildEngine()
    }

    suspend fun addSource(name: String, url: String): Long {
        require(url.startsWith("https://")) { "يُسمح برابط HTTPS فقط" }
        return dao.insertSource(FilterSource(name = name.ifBlank { url }, url = url))
    }

    suspend fun deleteSource(id: Long) {
        db.withTransaction {
            dao.deleteRulesBySource(id)
            dao.deleteSource(id)
        }
        rebuildEngine()
    }

    /** يستورد نصاً: JSON من تصدير التطبيق، أو أسطر hosts/domains/adblock. */
    suspend fun importText(text: String): Int = withContext(Dispatchers.IO) {
        val trimmed = text.trimStart()
        val rules: List<BlockedRule> =
            if (trimmed.startsWith("{")) {
                val arr = JSONObject(trimmed).getJSONArray("rules")
                (0 until arr.length()).map { i ->
                    val o = arr.getJSONObject(i)
                    BlockedRule(
                        pattern = o.getString("pattern"), type = o.optString("type", RuleType.DOMAIN),
                        action = o.optString("action", RuleAction.BLOCK), origin = RuleOrigin.USER, pinned = true
                    )
                }
            } else {
                ListParser.parse(text.lineSequence()).map {
                    BlockedRule(pattern = it.pattern, type = it.type, action = it.action, origin = RuleOrigin.USER, pinned = true)
                }.toList()
            }
        var added = 0
        rules.chunked(5000).forEach { chunk -> added += dao.insertRules(chunk).count { it != -1L } }
        rebuildEngine()
        added
    }

    /** يصدّر قواعد المستخدم والتعلم التلقائي كـ JSON. */
    suspend fun exportJson(): String = withContext(Dispatchers.IO) {
        val arr = JSONArray()
        dao.userAndAutoRules().forEach {
            arr.put(
                JSONObject().put("pattern", it.pattern).put("type", it.type)
                    .put("action", it.action).put("origin", it.origin)
            )
        }
        JSONObject().put("version", 1).put("rules", arr).toString(2)
    }

    // ───────────── قرارات المستخدم على النطاقات المرصودة ─────────────

    /** تثبيت: يحوّل قاعدة تلقائية (أو اقتراحاً) إلى قاعدة حجب دائمة للمستخدم. */
    suspend fun pinCandidate(domain: String) = withContext(Dispatchers.IO) {
        db.withTransaction {
            dao.deleteRuleByPattern(domain, RuleOrigin.AUTO, RuleAction.BLOCK)
            dao.insertRule(BlockedRule(pattern = domain, origin = RuleOrigin.USER, pinned = true))
            dao.setCandidateStatus(domain, CandidateStatus.APPROVED)
        }
        rebuildEngine()
    }

    /** رفض/تراجع: يزيل القاعدة التلقائية ولا يقترح النطاق ثانية. */
    suspend fun rejectCandidate(domain: String) = withContext(Dispatchers.IO) {
        db.withTransaction {
            dao.deleteRuleByPattern(domain, RuleOrigin.AUTO, RuleAction.BLOCK)
            dao.setCandidateStatus(domain, CandidateStatus.REJECTED)
        }
        rebuildEngine()
    }

    companion object {
        const val MAX_RULES_PER_SOURCE = 600_000
    }
}
