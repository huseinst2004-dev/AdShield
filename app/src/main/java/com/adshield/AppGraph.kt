package com.adshield

import android.content.Context
import com.adshield.data.AppDatabase
import com.adshield.data.QueryRecorder
import com.adshield.data.RuleRepository
import com.adshield.data.SettingsStore
import com.adshield.engine.RuleEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

/**
 * حاوية الاعتماديات (بدل مكتبة حقن): كائن وحيد للعملية يتشاركه الـ VPN والواجهة والـ Workers.
 * استدعاء init آمن ومتكرر.
 */
object AppGraph {
    lateinit var db: AppDatabase
    lateinit var engine: RuleEngine
    lateinit var settings: SettingsStore
    lateinit var repo: RuleRepository
    lateinit var recorder: QueryRecorder
    val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private var ready = false

    @Synchronized
    fun init(context: Context) {
        if (ready) return
        val app = context.applicationContext
        db = AppDatabase.build(app)
        engine = RuleEngine()
        settings = SettingsStore(app)
        repo = RuleRepository(db, engine, settings)
        recorder = QueryRecorder(db, appScope) { pkg -> labelOf(app, pkg) }
        ready = true
    }

    /** اسم التطبيق للعرض (قد يتعذّر بسبب قيود رؤية الحزم، فنرجع اسم الحزمة). */
    private fun labelOf(ctx: Context, pkg: String): String = try {
        val pm = ctx.packageManager
        pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
    } catch (_: Exception) {
        pkg
    }
}
