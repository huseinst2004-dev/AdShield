package com.adshield.data

import android.content.Context
import com.adshield.vpn.BlockMode
import com.adshield.vpn.Upstream
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** إعدادات المستخدم (كلها محلية على الجهاز). */
data class AppSettings(
    val autoLearn: Boolean = true,
    /** درجة الإضافة التلقائية للحجب. */
    val autoThreshold: Int = 70,
    /** درجة ظهور النطاق كاقتراح. */
    val suggestThreshold: Int = 40,
    /** أقل عدد مرات رصد قبل أي قرار تلقائي. */
    val minHits: Int = 2,
    val wifiOnlySync: Boolean = true,
    val syncHours: Int = 24,
    val blockMode: BlockMode = BlockMode.SINKHOLE,
    /** إرجاع "لا بيانات" لسجلات HTTPS/SVCB لتقليل اكتشاف HTTP/3 (QUIC). */
    val blockHttpsRecords: Boolean = true,
    val upstream: Upstream = Upstream.CLOUDFLARE,
    val seeded: Boolean = false
)

/** تخزين الإعدادات في SharedPreferences مع بث الحالة عبر StateFlow. */
class SettingsStore(context: Context) {
    private val sp = context.getSharedPreferences("adshield_settings", Context.MODE_PRIVATE)
    private val _state = MutableStateFlow(read())
    val state: StateFlow<AppSettings> = _state.asStateFlow()
    val current: AppSettings get() = _state.value

    @Synchronized
    fun update(change: (AppSettings) -> AppSettings) {
        val n = change(_state.value)
        sp.edit()
            .putBoolean("autoLearn", n.autoLearn)
            .putInt("autoThreshold", n.autoThreshold)
            .putInt("suggestThreshold", n.suggestThreshold)
            .putInt("minHits", n.minHits)
            .putBoolean("wifiOnlySync", n.wifiOnlySync)
            .putInt("syncHours", n.syncHours)
            .putString("blockMode", n.blockMode.name)
            .putBoolean("blockHttpsRecords", n.blockHttpsRecords)
            .putString("upstream", n.upstream.name)
            .putBoolean("seeded", n.seeded)
            .apply()
        _state.value = n
    }

    private fun read(): AppSettings {
        val d = AppSettings()
        return AppSettings(
            autoLearn = sp.getBoolean("autoLearn", d.autoLearn),
            autoThreshold = sp.getInt("autoThreshold", d.autoThreshold),
            suggestThreshold = sp.getInt("suggestThreshold", d.suggestThreshold),
            minHits = sp.getInt("minHits", d.minHits),
            wifiOnlySync = sp.getBoolean("wifiOnlySync", d.wifiOnlySync),
            syncHours = sp.getInt("syncHours", d.syncHours),
            blockMode = runCatching { BlockMode.valueOf(sp.getString("blockMode", "")!!) }.getOrDefault(d.blockMode),
            blockHttpsRecords = sp.getBoolean("blockHttpsRecords", d.blockHttpsRecords),
            upstream = runCatching { Upstream.valueOf(sp.getString("upstream", "")!!) }.getOrDefault(d.upstream),
            seeded = sp.getBoolean("seeded", d.seeded)
        )
    }
}
