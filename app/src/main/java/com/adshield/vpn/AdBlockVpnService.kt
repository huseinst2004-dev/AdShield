package com.adshield.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.adshield.AppGraph
import com.adshield.data.QueryRecorder
import com.adshield.engine.RuleEngine
import com.adshield.ui.MainActivity
import kotlinx.coroutines.runBlocking
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * خدمة VPN محلية تعمل كحفرة DNS (DNS sinkhole).
 *
 * الفكرة: نعلن لنظام أندرويد أن خادم DNS هو عنوان وهمي داخل نفقنا ونوجّه هذا العنوان وحده
 * إلى واجهة TUN. فلا يمرّ عبرنا سوى استعلامات DNS، وتبقى بقية الحركة تذهب مباشرة
 * إلى الشبكة بلا أي تعديل أو فك تشفير. لكل استعلام:
 *   حظر ← رد حجب فوري | سماح ← تمرير إلى DoH ثم إرجاع الرد.
 */
class AdBlockVpnService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    private var loopThread: Thread? = null
    private var pool: ExecutorService? = null
    @Volatile private var running = false

    override fun onCreate() {
        super.onCreate()
        AppGraph.init(applicationContext)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            return START_NOT_STICKY
        }
        enterForeground()
        if (!running) startVpn()
        return START_STICKY
    }

    override fun onRevoke() {
        // المستخدم ألغى الإذن أو شغّل VPN آخر
        stopVpn()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    // ───────────────────────── التشغيل ─────────────────────────

    private fun startVpn() {
        val builder = Builder()
            .setSession("AdShield")
            .setMtu(MTU)
            // عنوان العميل وخادم DNS الوهمي (IPv4 + IPv6) ويُوجَّه الخادم وحده إلى النفق
            .addAddress(CLIENT_V4, 32).addDnsServer(DNS_V4).addRoute(DNS_V4, 32)
            .addAddress(CLIENT_V6, 128).addDnsServer(DNS_V6).addRoute(DNS_V6, 128)
            .setBlocking(true)
        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)
        // تطبيقنا خارج النفق: طلبات DoH وتنزيل القوائم لا تدخل في حلقة
        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {
        }

        val fd = builder.establish() ?: run {
            stopVpn()
            return
        }
        tun = fd
        running = true
        VpnState.running.value = true
        pool = Executors.newFixedThreadPool(WORKERS)

        loopThread = Thread({ packetLoop(fd) }, "adshield-tun").also { it.start() }
    }

    private fun packetLoop(fd: ParcelFileDescriptor) {
        val g = AppGraph
        // نجهّز القواعد قبل أول قراءة؛ الحزم تنتظر في النفق مؤقتاً
        runBlocking {
            g.repo.seedIfNeeded()
            g.repo.rebuildEngine()
        }
        val input = FileInputStream(fd.fileDescriptor)
        val output = FileOutputStream(fd.fileDescriptor)
        val buf = ByteArray(32767)
        val upstream = DnsUpstream(g.settings)
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

        try {
            while (running) {
                val n = input.read(buf)
                if (n <= 0) continue
                val pkt = PacketParser.parse(buf, n) ?: continue
                pool?.execute { handleQuery(pkt, output, upstream, cm, g.engine, g.recorder) }
            }
        } catch (_: IOException) {
            // إغلاق الواجهة أثناء الإيقاف: خروج طبيعي
        } finally {
            if (running) stopVpn()
        }
    }

    // ───────────────────────── معالجة استعلام ─────────────────────────

    private fun handleQuery(
        pkt: UdpDnsPacket, output: FileOutputStream, upstream: DnsUpstream,
        cm: ConnectivityManager, engine: RuleEngine, recorder: QueryRecorder
    ) {
        try {
            val settings = AppGraph.settings.current
            val q = DnsMessage.parseQuestion(pkt.dns)
            val reply: ByteArray

            if (q == null) {
                // رسالة لا نفهمها: نمرّرها كما هي دون حكم
                reply = upstream.resolve(pkt.dns) ?: return
            } else {
                val pkg = ownerPackage(pkt, cm)
                val decision = engine.evaluate(q.name)
                val isAddressQuery = q.type == DnsMessage.TYPE_A || q.type == DnsMessage.TYPE_AAAA

                reply = when {
                    decision.blocked -> DnsMessage.buildBlocked(pkt.dns, q, settings.blockMode)
                    // تقليل QUIC: لا نعلن عن h3 عبر سجلات HTTPS/SVCB
                    q.type == DnsMessage.TYPE_HTTPS && settings.blockHttpsRecords ->
                        DnsMessage.buildNoData(pkt.dns, q)
                    else -> upstream.resolve(pkt.dns) ?: DnsMessage.buildServFail(pkt.dns, q)
                }.let { r ->
                    // لا نجزّئ حزم IP: الرد الأكبر من الـ MTU يُقتصّ ليعيد العميل المحاولة
                    if (r.size > MAX_UDP_PAYLOAD) DnsMessage.buildTruncated(pkt.dns, q) else r
                }

                if (isAddressQuery || decision.blocked) {
                    recorder.record(
                        QueryRecorder.Event(
                            ts = System.currentTimeMillis(),
                            domain = q.name,
                            pkg = pkg,
                            blocked = decision.blocked,
                            reason = decision.rule ?: decision.reason.name,
                            // نرصد للتعلم التلقائي ما سُمح به فقط
                            observe = !decision.blocked && isAddressQuery
                        )
                    )
                }
            }

            val packet = PacketParser.buildResponse(pkt, reply)
            synchronized(output) { output.write(packet) }
        } catch (_: Exception) {
            // استعلام فاشل لا يجب أن يُسقط الخدمة
        }
    }

    /** يحدد التطبيق صاحب الاستعلام عبر UID الاتصال (أندرويد 10+). */
    private fun ownerPackage(pkt: UdpDnsPacket, cm: ConnectivityManager): String? {
        if (Build.VERSION.SDK_INT < 29) return null
        return try {
            val local = InetSocketAddress(InetAddress.getByAddress(pkt.srcAddr), pkt.srcPort)
            val remote = InetSocketAddress(InetAddress.getByAddress(pkt.dstAddr), pkt.dstPort)
            val uid = cm.getConnectionOwnerUid(OsConstants.IPPROTO_UDP, local, remote)
            if (uid < 0) null else packageManager.getPackagesForUid(uid)?.firstOrNull()
        } catch (_: Throwable) {
            null
        }
    }

    // ───────────────────────── الإيقاف والإشعار ─────────────────────────

    private fun stopVpn() {
        running = false
        VpnState.running.value = false
        try { tun?.close() } catch (_: IOException) {}
        tun = null
        pool?.shutdownNow()
        pool = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun enterForeground() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "حالة الحماية", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        val stop = PendingIntent.getService(
            this, 1, Intent(this, AdBlockVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE
        )
        val n: Notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle("درع الإعلانات يعمل")
            .setContentText("حجب الإعلانات على مستوى DNS")
            .setContentIntent(open)
            .addAction(0, "إيقاف", stop)
            .setOngoing(true)
            .build()
        val type = if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED else 0
        ServiceCompat.startForeground(this, NOTIFICATION_ID, n, type)
    }

    companion object {
        const val ACTION_START = "com.adshield.START"
        const val ACTION_STOP = "com.adshield.STOP"
        private const val CHANNEL_ID = "adshield_status"
        private const val NOTIFICATION_ID = 1

        // عناوين خاصة داخل النفق (لا تتعارض مع شبكات منزلية شائعة)
        private const val CLIENT_V4 = "10.111.222.2"
        private const val DNS_V4 = "10.111.222.1"
        private const val CLIENT_V6 = "fd11:2233:4455::2"
        private const val DNS_V6 = "fd11:2233:4455::1"

        private const val MTU = 1500
        private const val WORKERS = 6
        private const val MAX_UDP_PAYLOAD = 1400
    }
}
