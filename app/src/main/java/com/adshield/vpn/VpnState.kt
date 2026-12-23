package com.adshield.vpn

import kotlinx.coroutines.flow.MutableStateFlow

/** حالة تشغيل الخدمة، تقرؤها الواجهة. */
object VpnState {
    val running = MutableStateFlow(false)
}
