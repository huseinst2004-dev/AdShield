package com.adshield.ui

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.adshield.AppGraph
import com.adshield.data.AppSettings
import com.adshield.data.FilterSource
import com.adshield.data.RuleAction
import com.adshield.data.BlockedRule
import com.adshield.vpn.VpnState
import com.adshield.work.AutoDiscovery
import com.adshield.work.Scheduler
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.FlowPreview
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.debounce
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/** حالة الواجهة وأفعالها. كل العمليات الثقيلة على Dispatchers.IO. */
class MainViewModel(app: Application) : AndroidViewModel(app) {

    private val g = AppGraph
    private val dao = g.db.dao()
    private val repo = g.repo

    private fun <T> Flow<T>.state(initial: T) = stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), initial)

    val running = VpnState.running
    val settings = g.settings.state

    val totalQueries = dao.observeTotal().state(0)
    val totalBlocked = dao.observeBlocked().state(0)
    val ruleCount = dao.observeRuleCount().state(0)
    val topApps = dao.observeTopApps().state(emptyList())
    val log = dao.observeLog().state(emptyList())
    val sources = dao.observeSources().state(emptyList())
    val candidates = dao.observeCandidates().state(emptyList())

    val ruleQuery = MutableStateFlow("")

    @OptIn(FlowPreview::class, ExperimentalCoroutinesApi::class)
    val rules = ruleQuery.debounce(200).flatMapLatest { dao.observeRules(it.trim()) }.state(emptyList<BlockedRule>())

    val syncing = MutableStateFlow(false)

    private val _messages = MutableSharedFlow<String>(extraBufferCapacity = 8)
    val messages = _messages.asSharedFlow()

    private fun say(text: String) {
        _messages.tryEmit(text)
    }

    private fun launchIo(block: suspend () -> Unit) = viewModelScope.launch(Dispatchers.IO) {
        try {
            block()
        } catch (e: Exception) {
            say("تعذّر التنفيذ: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    // ───────── الإعدادات ─────────
    fun updateSettings(change: (AppSettings) -> AppSettings) {
        val old = g.settings.current
        g.settings.update(change)
        val new = g.settings.current
        if (old.wifiOnlySync != new.wifiOnlySync || old.syncHours != new.syncHours) {
            Scheduler.schedule(getApplication(), new)
        }
        if (old.autoLearn != new.autoLearn || old.autoThreshold != new.autoThreshold ||
            old.suggestThreshold != new.suggestThreshold || old.minHits != new.minHits
        ) {
            Scheduler.discoverNow(getApplication())
        }
    }

    // ───────── القوائم ─────────
    /** تعمل في نطاق التطبيق لا الـ ViewModel، فلا تُلغى عند مغادرة الشاشة. */
    fun syncNow() {
        if (syncing.value) return
        syncing.value = true
        g.appScope.launch {
            try {
                val (ok, fail) = repo.syncAll()
                val added = AutoDiscovery.run()
                say("اكتملت المزامنة: $ok ناجحة، $fail فاشلة، وأُضيف $added نطاق تلقائياً")
            } catch (e: Exception) {
                say("تعذّرت المزامنة: ${e.message ?: e.javaClass.simpleName}")
            } finally {
                syncing.value = false
            }
        }
    }

    fun setSourceEnabled(s: FilterSource, enabled: Boolean) = launchIo { repo.setSourceEnabled(s.id, enabled) }

    fun addSource(name: String, url: String) = launchIo {
        repo.addSource(name, url.trim())
        say("أُضيفت القائمة. اضغط «تحديث الآن» لتنزيلها")
    }

    fun deleteSource(s: FilterSource) = launchIo { repo.deleteSource(s.id) }

    fun addRule(text: String, action: String) = launchIo {
        if (!repo.addUserRule(text, action)) say("صيغة غير صالحة. اكتب نطاقاً مثل ads.example.com أو *.example.com")
        else say(if (action == RuleAction.ALLOW) "أُضيف إلى قائمة السماح" else "أُضيف إلى قائمة الحجب")
    }

    fun deleteRule(r: BlockedRule) = launchIo { repo.deleteRule(r.id) }

    fun exportTo(uri: Uri) = launchIo {
        val json = repo.exportJson()
        getApplication<Application>().contentResolver.openOutputStream(uri)?.use { it.write(json.toByteArray()) }
        say("تم التصدير")
    }

    fun importFrom(uri: Uri) = launchIo {
        val text = getApplication<Application>().contentResolver.openInputStream(uri)?.use { it.readBytes().decodeToString() }
            ?: error("تعذّرت قراءة الملف")
        say("استُورد ${repo.importText(text)} قاعدة")
    }

    // ───────── التعلم التلقائي ─────────
    fun pin(domain: String) = launchIo { repo.pinCandidate(domain) }
    fun reject(domain: String) = launchIo { repo.rejectCandidate(domain) }

    // ───────── التنظيف ─────────
    fun clearLog() = launchIo { dao.clearLog() }
    fun clearStats() = launchIo { dao.clearStats() }
}
