package com.adshield.work

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.adshield.AppGraph
import com.adshield.data.AppSettings
import java.util.concurrent.TimeUnit

/** تحليل النطاقات المرصودة وإضافة قواعد الحجب المحدّثة. لا يحتاج إنترنت. */
class AutoDiscoveryWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        AppGraph.init(applicationContext)
        return try {
            AutoDiscovery.run()
            Result.success()
        } catch (_: Exception) {
            Result.retry()
        }
    }
}

/** مزامنة قوائم الاشتراك الخارجية ثم تشغيل الاكتشاف على نتائجها. */
class FilterSyncWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        AppGraph.init(applicationContext)
        return try {
            val (ok, fail) = AppGraph.repo.syncAll()
            AutoDiscovery.run() // قد تغطي القوائم الجديدة نطاقات كانت مقترحة
            if (ok == 0 && fail > 0) Result.retry() else Result.success()
        } catch (_: Exception) {
            Result.retry()
        }
    }
}

/** جدولة المهام الدورية عبر WorkManager حسب إعدادات المستخدم. */
object Scheduler {
    private const val SYNC = "filter-sync"
    private const val DISCOVERY = "auto-discovery"

    fun schedule(ctx: Context, s: AppSettings) {
        val wm = WorkManager.getInstance(ctx)
        val net = if (s.wifiOnlySync) NetworkType.UNMETERED else NetworkType.CONNECTED

        val sync = PeriodicWorkRequestBuilder<FilterSyncWorker>(s.syncHours.toLong(), TimeUnit.HOURS)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(net).setRequiresBatteryNotLow(true).build())
            .build()
        wm.enqueueUniquePeriodicWork(SYNC, ExistingPeriodicWorkPolicy.UPDATE, sync)

        val discovery = PeriodicWorkRequestBuilder<AutoDiscoveryWorker>(15, TimeUnit.MINUTES)
            .setConstraints(Constraints.Builder().setRequiresBatteryNotLow(true).build())
            .build()
        wm.enqueueUniquePeriodicWork(DISCOVERY, ExistingPeriodicWorkPolicy.UPDATE, discovery)
    }

    /** تحليل فوري خارج الجدول (يُستدعى بعد تغيير إعدادات التعلم مثلاً). */
    fun discoverNow(ctx: Context) {
        WorkManager.getInstance(ctx).enqueueUniqueWork(
            "$DISCOVERY-now", ExistingWorkPolicy.REPLACE, OneTimeWorkRequestBuilder<AutoDiscoveryWorker>().build()
        )
    }
}
