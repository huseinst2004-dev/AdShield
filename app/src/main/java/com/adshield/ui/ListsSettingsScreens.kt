package com.adshield.ui

import android.content.Intent
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.adshield.data.AppSettings
import com.adshield.data.RuleAction
import com.adshield.vpn.BlockMode
import com.adshield.vpn.Upstream
import java.text.DateFormat
import java.util.Date
import kotlin.math.roundToInt

// ───────────────────────── إدارة القوائم ─────────────────────────

@Composable
fun ListsScreen(vm: MainViewModel, modifier: Modifier = Modifier) {
    val sources by vm.sources.collectAsStateWithLifecycle()
    val rules by vm.rules.collectAsStateWithLifecycle()
    val query by vm.ruleQuery.collectAsStateWithLifecycle()
    val syncing by vm.syncing.collectAsStateWithLifecycle()
    var newRule by remember { mutableStateOf("") }
    var showAddSource by remember { mutableStateOf(false) }

    val exporter = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        if (uri != null) vm.exportTo(uri)
    }
    val importer = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) vm.importFrom(uri)
    }

    LazyColumn(
        modifier = modifier,
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { vm.syncNow() }, enabled = !syncing) { Text(if (syncing) "جارٍ التحديث…" else "تحديث الآن") }
                OutlinedButton(onClick = { showAddSource = true }) { Text("إضافة قائمة") }
            }
        }
        item { SectionTitle("قوائم الاشتراك") }
        items(sources, key = { it.id }) { s ->
            Card {
                Row(Modifier.padding(12.dp).fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(s.name, style = MaterialTheme.typography.bodyLarge)
                        val updated = if (s.lastUpdated == 0L) "لم تُحدَّث بعد"
                        else DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(s.lastUpdated))
                        Text("${s.ruleCount} قاعدة • $updated", style = MaterialTheme.typography.bodySmall)
                        s.lastError?.let { Text("خطأ: $it", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                    }
                    if (!s.builtIn) TextButton(onClick = { vm.deleteSource(s) }) { Text("حذف") }
                    Switch(checked = s.enabled, onCheckedChange = { vm.setSourceEnabled(s, it) })
                }
            }
        }

        item { SectionTitle("إضافة قاعدة يدوية") }
        item {
            OutlinedTextField(
                value = newRule, onValueChange = { newRule = it }, singleLine = true,
                label = { Text("نطاق أو *.نطاق أو ||نطاق^") }, modifier = Modifier.fillMaxWidth()
            )
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { vm.addRule(newRule, RuleAction.BLOCK); newRule = "" }, enabled = newRule.isNotBlank()) { Text("حجب") }
                OutlinedButton(onClick = { vm.addRule(newRule, RuleAction.ALLOW); newRule = "" }, enabled = newRule.isNotBlank()) { Text("سماح") }
                OutlinedButton(onClick = { importer.launch(arrayOf("*/*")) }) { Text("استيراد") }
                OutlinedButton(onClick = { exporter.launch("adshield-rules.json") }) { Text("تصدير") }
            }
        }

        item { SectionTitle("القواعد") }
        item {
            OutlinedTextField(
                value = query, onValueChange = { vm.ruleQuery.value = it }, singleLine = true,
                label = { Text("بحث") }, modifier = Modifier.fillMaxWidth()
            )
        }
        items(rules, key = { it.id }) { r ->
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(r.pattern, style = MaterialTheme.typography.bodyMedium)
                    Text(
                        "${if (r.action == RuleAction.ALLOW) "سماح" else "حجب"} • ${r.type} • ${r.origin}",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                TextButton(onClick = { vm.deleteRule(r) }) { Text("حذف") }
            }
        }
    }

    if (showAddSource) AddSourceDialog(
        onDismiss = { showAddSource = false },
        onAdd = { n, u -> vm.addSource(n, u); showAddSource = false }
    )
}

@Composable
private fun AddSourceDialog(onDismiss: () -> Unit, onAdd: (String, String) -> Unit) {
    var name by remember { mutableStateOf("") }
    var url by remember { mutableStateOf("https://") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("إضافة قائمة اشتراك") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(name, { name = it }, label = { Text("الاسم") }, singleLine = true)
                OutlinedTextField(url, { url = it }, label = { Text("الرابط (HTTPS)") }, singleLine = true)
                Text("الصيغ المدعومة: hosts وقائمة نطاقات وadblock (||نطاق^).", style = MaterialTheme.typography.bodySmall)
            }
        },
        confirmButton = { TextButton(onClick = { onAdd(name, url) }, enabled = url.startsWith("https://") && url.length > 12) { Text("إضافة") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("إلغاء") } }
    )
}

// ───────────────────────── الإعدادات ─────────────────────────

@Composable
fun SettingsScreen(vm: MainViewModel, modifier: Modifier = Modifier) {
    val s by vm.settings.collectAsStateWithLifecycle()
    val ctx = LocalContext.current

    LazyColumn(
        modifier = modifier,
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item { SectionTitle("التحديث التلقائي الذكي") }
        item { SwitchRow("إضافة النطاقات الإعلانية المكتشفة تلقائياً", s.autoLearn) { v -> vm.updateSettings { it.copy(autoLearn = v) } } }
        item {
            SliderRow("حد الحجب التلقائي: ${s.autoThreshold}", s.autoThreshold.toFloat(), 50f..100f) { v ->
                vm.updateSettings { it.copy(autoThreshold = v.roundToInt().coerceAtLeast(it.suggestThreshold)) }
            }
        }
        item {
            SliderRow("حد الاقتراح: ${s.suggestThreshold}", s.suggestThreshold.toFloat(), 20f..80f) { v ->
                vm.updateSettings { it.copy(suggestThreshold = v.roundToInt().coerceAtMost(it.autoThreshold)) }
            }
        }
        item {
            SliderRow("أقل عدد مرات رصد: ${s.minHits}", s.minHits.toFloat(), 1f..10f) { v ->
                vm.updateSettings { it.copy(minHits = v.roundToInt()) }
            }
        }
        item { SwitchRow("مزامنة القوائم عبر Wi-Fi فقط", s.wifiOnlySync) { v -> vm.updateSettings { it.copy(wifiOnlySync = v) } } }
        item {
            Column {
                Text("فترة مزامنة القوائم", style = MaterialTheme.typography.bodyMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(6, 12, 24, 48).forEach { h ->
                        FilterChip(selected = s.syncHours == h, onClick = { vm.updateSettings { it.copy(syncHours = h) } }, label = { Text("$h ساعة") })
                    }
                }
            }
        }

        item { SectionTitle("طريقة الحجب") }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                BlockMode.entries.forEach { m ->
                    FilterChip(selected = s.blockMode == m, onClick = { vm.updateSettings { it.copy(blockMode = m) } }, label = { Text(m.label) })
                }
            }
        }
        item { SwitchRow("تقليل QUIC/HTTP3 (إخفاء سجلات HTTPS من DNS)", s.blockHttpsRecords) { v -> vm.updateSettings { it.copy(blockHttpsRecords = v) } } }

        item { SectionTitle("خادم DNS الموثوق (DoH)") }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Upstream.entries.forEach { u ->
                    FilterChip(selected = s.upstream == u, onClick = { vm.updateSettings { it.copy(upstream = u) } }, label = { Text(u.label) })
                }
            }
        }

        item { SectionTitle("الاستمرارية والخصوصية") }
        item {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    "لعمل الحماية في الخلفية دون أن يوقفها النظام، اسمح للتطبيق بالعمل دون قيود بطارية.",
                    style = MaterialTheme.typography.bodySmall
                )
                OutlinedButton(onClick = { ctx.startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }) {
                    Text("إعدادات تحسين البطارية")
                }
            }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { vm.clearLog() }) { Text("مسح السجل") }
                OutlinedButton(onClick = { vm.clearStats() }) { Text("تصفير الإحصاءات") }
            }
        }
        item {
            Text(
                "الخصوصية: لا يُرسل التطبيق أي بيانات عنك. الاتصالات الوحيدة: خادم DNS الذي تختاره، " +
                    "وتنزيل القوائم التي تفعّلها.",
                style = MaterialTheme.typography.bodySmall
            )
        }
    }
}

@Composable
private fun SwitchRow(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(label, Modifier.weight(1f).padding(end = 8.dp), style = MaterialTheme.typography.bodyMedium)
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

@Composable
private fun SliderRow(label: String, value: Float, range: ClosedFloatingPointRange<Float>, onChange: (Float) -> Unit) {
    Column {
        Text(label, style = MaterialTheme.typography.bodyMedium)
        Slider(value = value, onValueChange = onChange, valueRange = range)
    }
}
