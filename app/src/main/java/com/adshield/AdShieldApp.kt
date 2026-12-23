package com.adshield

import android.app.Application
import com.adshield.work.Scheduler
import kotlinx.coroutines.launch

class AdShieldApp : Application() {
    override fun onCreate() {
        super.onCreate()
        AppGraph.init(this)
        AppGraph.appScope.launch {
            AppGraph.repo.seedIfNeeded()
            AppGraph.repo.rebuildEngine()
        }
        Scheduler.schedule(this, AppGraph.settings.current)
    }
}
