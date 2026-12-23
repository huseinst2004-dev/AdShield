package com.adshield.vpn

import com.adshield.data.SettingsStore
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL

/** خوادم DNS الموثوقة (DoH أساساً، وUDP احتياطياً). العناوين بالـ IP لتفادي حلقة الاستعلام. */
enum class Upstream(val label: String, val dohUrl: String, val udpHost: String) {
    CLOUDFLARE("Cloudflare", "https://1.1.1.1/dns-query", "1.1.1.1"),
    QUAD9("Quad9", "https://9.9.9.9/dns-query", "9.9.9.9"),
    GOOGLE("Google", "https://8.8.8.8/dns-query", "8.8.8.8")
}

/**
 * يمرّر الاستعلامات المسموحة إلى الخادم الأعلى.
 * تطبيقنا مستثنى من الـ VPN (addDisallowedApplication) فلا تحتاج هذه المقابس إلى protect().
 */
class DnsUpstream(private val settings: SettingsStore) {

    fun resolve(query: ByteArray): ByteArray? {
        val up = settings.current.upstream
        return doh(up.dohUrl, query) ?: udp(up.udpHost, query)
    }

    /** DNS عبر HTTPS (RFC 8484، طريقة POST). */
    private fun doh(url: String, query: ByteArray): ByteArray? {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = 4000
                readTimeout = 5000
                useCaches = false
                setRequestProperty("Content-Type", "application/dns-message")
                setRequestProperty("Accept", "application/dns-message")
            }
            conn.outputStream.use { it.write(query) }
            if (conn.responseCode == 200) conn.inputStream.use { it.readBytes() } else null
        } catch (_: Exception) {
            null
        } finally {
            conn?.disconnect()
        }
    }

    /** احتياطي UDP:53 عند تعذّر DoH (شبكة تحجب 443 مثلاً). */
    private fun udp(host: String, query: ByteArray): ByteArray? = try {
        DatagramSocket().use { s ->
            s.soTimeout = 3000
            s.connect(InetAddress.getByName(host), 53)
            s.send(DatagramPacket(query, query.size))
            val buf = ByteArray(4096)
            val p = DatagramPacket(buf, buf.size)
            s.receive(p)
            buf.copyOf(p.length)
        }
    } catch (_: Exception) {
        null
    }
}
