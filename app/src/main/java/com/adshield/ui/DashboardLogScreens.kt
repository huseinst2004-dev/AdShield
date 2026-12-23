package com.adshield.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.adshield.data.CandidateStatus
import com.adshield.data.ObservedCandidate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun SectionTitle(text: String) {
    Text(text, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
}

// ───────────────────────── لوحة التحكم ─────────────────────────

@Composable
fun DashboardScreen(vm: MainViewModel, onToggle: () -> Unit, modifier: Modifier = Modifier) {
    val running by vm.running.collectAsStateWithLifecycle()
    val total by vm.totalQueries.collectAsStateWithLifecycle()
    val blocked by vm.totalBlocked.collectAsStateWithLifecycle()
    val rules by vm.ruleCount.collectAsStateWithLifecycle()
    val candidates by vm.candidates.collectAsStateWithLifecycle()
    val apps by vm.topApps.collectAsStateWithLifecycle()

    LazyColumn(
        modifier = modifier,
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = if (running) MaterialTheme.colorScheme.primaryContainer
                    else MaterialTheme.colorScheme.surfaceVariant
                )
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(if (running) "الحماية تعمل" else "الحماية متوقفة", style = MaterialTheme.typography.headlineSmall)
                    Text("حجب الإعلانات على مستوى DNS لكل المتصفحات والتطبيقات", style = MaterialTheme.typography.bodyMedium)
                    Button(onClick = onToggle) { Text(if (running) "إيقاف" else "تشغيل") }
                }
            }
        }
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                StatCard("الاستعلامات", total.toString(), Modifier.weight(1f))
                StatCard("المحجوبة", blocked.toString(), Modifier.weight(1f))
                StatCard("القواعد", rules.toString(), Modifier.weight(1f))
            }
        }
        item { LimitationsCard() }

        if (candidates.isNotEmpty()) {
            item { SectionTitle("التعلّم التلقائي") }
            items(candidates, key = { it.domain }) { c -> CandidateRow(c, vm) }
        }

        item { SectionTitle("أكثر التطبيقات حجباً") }
        if (apps.isEmpty()) item { Text("لا بيانات بعد. شغّل الحماية وتصفّح قليلاً.") }
        items(apps, key = { it.packageName }) { a ->
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Column(Modifier.weight(1f)) {
                    Text(a.label, style = MaterialTheme.typography.bodyLarge)
                    Text(a.packageName, style = MaterialTheme.typography.bodySmall)
                }
                Text("${a.blocked} / ${a.total}", style = MaterialTheme.typography.bodyLarge)
            }
        }
    }
}

@Composable
private fun StatCard(title: String, value: String, modifier: Modifier) {
    Card(modifier) {
        Column(Modifier.padding(12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(value, style = MaterialTheme.typography.titleLarge)
            Text(title, style = MaterialTheme.typography.bodySmall)
        }
    }
}

/** شفافية في حدود الأداة: تظهر دائماً في الرئيسية. */
@Composable
private fun LimitationsCard() {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer)) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("حدود التقنية", style = MaterialTheme.typography.titleSmall)
            Text(
                "الحجب يتم بمنع حلّ أسماء النطاقات الإعلانية. الإعلانات المدمجة في نفس خادم التطبيق " +
                    "أو الموقع (First-party) مثل يوتيوب وإعلانات التطبيقات التي تخدم إعلاناتها من نطاقها " +
                    "لا يمكن حجبها بدون Root أو شهادة وسيطة، كما أن QUIC/HTTP3 والـ ECH يحدّان من الحجب. " +
                    "لا يُفكّ أي تشفير ولا تُجمع بيانات شخصية؛ كل السجلات تبقى على جهازك.",
                style = MaterialTheme.typography.bodySmall
            )
        }
    }
}

@Composable
private fun CandidateRow(c: ObservedCandidate, vm: MainViewModel) {
    val auto = c.status == CandidateStatus.AUTO_BLOCKED
    Card {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(c.domain, style = MaterialTheme.typography.bodyLarge)
            Text(
                (if (auto) "حُجب تلقائياً" else "اقتراح") + " • الدرجة ${c.score} • ${c.hits} مرة" +
                    (c.topPackage?.let { " • $it" } ?: ""),
                style = MaterialTheme.typography.bodySmall
            )
            if (c.reasons.isNotBlank()) Text(c.reasons, style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { vm.pin(c.domain) }) { Text(if (auto) "تثبيت" else "حجب") }
                OutlinedButton(onClick = { vm.reject(c.domain) }) { Text(if (auto) "تراجع" else "آمن") }
            }
        }
    }
}

// ───────────────────────── السجل المباشر ─────────────────────────

@Composable
fun LogScreen(vm: MainViewModel, modifier: Modifier = Modifier) {
    val log by vm.log.collectAsStateWithLifecycle()
    val fmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    Column(modifier.padding(horizontal = 16.dp)) {
        Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically) {
            SectionTitle("آخر الاستعلامات")
            OutlinedButton(onClick = { vm.clearLog() }) { Text("مسح") }
        }
        if (log.isEmpty()) Text("لا استعلامات بعد.")
        LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(log, key = { it.id }) { e ->
                val color = if (e.blocked) Color(0xFFC62828) else MaterialTheme.colorScheme.onSurface
                Column {
                    Text(e.domain, color = color, style = MaterialTheme.typography.bodyMedium)
                    Text(
                        "${fmt.format(Date(e.ts))} • ${if (e.blocked) "محجوب" else "مسموح"}" +
                            (e.packageName?.let { " • $it" } ?: ""),
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}
