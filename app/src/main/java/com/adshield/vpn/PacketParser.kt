package com.adshield.vpn

/** حزمة UDP تحمل استعلام DNS، بعد فك ترويسة IP/UDP. */
class UdpDnsPacket(
    val ipVersion: Int,
    val srcAddr: ByteArray,
    val dstAddr: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val dns: ByteArray
)

/**
 * طبقة الحزم: تحليل IPv4/IPv6 + UDP، وبناء الردود مع حساب checksum صحيح.
 * لا تعتمد على أي واجهة أندرويد فتُختبر على JVM مباشرة.
 *
 * حدود معروفة: لا تدعم تجزئة IPv4 ولا ترويسات امتداد IPv6 ولا DNS عبر TCP.
 */
object PacketParser {

    /** يرجع null لكل ما ليس استعلام DNS عبر UDP:53 صالحاً. */
    fun parse(buf: ByteArray, len: Int): UdpDnsPacket? {
        if (len < 28) return null
        val version = (buf[0].toInt() ushr 4) and 0xF
        val ipHeaderLen: Int
        val protocol: Int
        val addrLen: Int
        val srcOffset: Int
        when (version) {
            4 -> {
                ipHeaderLen = (buf[0].toInt() and 0x0F) * 4
                if (ipHeaderLen < 20 || len < ipHeaderLen + 8) return null
                // نتجاهل الأجزاء المجزأة (MF أو إزاحة غير صفرية)
                val fragOffset = ((buf[6].toInt() and 0x1F) shl 8) or (buf[7].toInt() and 0xFF)
                if (fragOffset != 0 || (buf[6].toInt() and 0x20) != 0) return null
                protocol = buf[9].toInt() and 0xFF
                addrLen = 4
                srcOffset = 12
            }
            6 -> {
                if (len < 48) return null
                ipHeaderLen = 40
                protocol = buf[6].toInt() and 0xFF
                addrLen = 16
                srcOffset = 8
            }
            else -> return null
        }
        if (protocol != 17) return null

        val srcPort = u16(buf, ipHeaderLen)
        val dstPort = u16(buf, ipHeaderLen + 2)
        val udpLen = u16(buf, ipHeaderLen + 4)
        if (dstPort != 53) return null
        val payloadLen = minOf(udpLen - 8, len - ipHeaderLen - 8)
        if (payloadLen < 12) return null

        return UdpDnsPacket(
            ipVersion = version,
            srcAddr = buf.copyOfRange(srcOffset, srcOffset + addrLen),
            dstAddr = buf.copyOfRange(srcOffset + addrLen, srcOffset + 2 * addrLen),
            srcPort = srcPort,
            dstPort = dstPort,
            dns = buf.copyOfRange(ipHeaderLen + 8, ipHeaderLen + 8 + payloadLen)
        )
    }

    /** يبني رد IP+UDP يعكس العناوين والمنافذ للطلب الأصلي. */
    fun buildResponse(req: UdpDnsPacket, dnsPayload: ByteArray): ByteArray =
        buildUdp(req.ipVersion, req.dstAddr, req.srcAddr, req.dstPort, req.srcPort, dnsPayload)

    /** يبني حزمة IP+UDP كاملة (IPv4 أو IPv6). */
    fun buildUdp(
        version: Int, src: ByteArray, dst: ByteArray,
        srcPort: Int, dstPort: Int, payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val ipLen = if (version == 6) 40 else 20
        val out = ByteArray(ipLen + udpLen)

        if (version == 6) {
            out[0] = 0x60.toByte()
            put16(out, 4, udpLen)
            out[6] = 17            // Next Header = UDP
            out[7] = 64            // Hop Limit
            System.arraycopy(src, 0, out, 8, 16)
            System.arraycopy(dst, 0, out, 24, 16)
        } else {
            out[0] = 0x45.toByte() // IPv4 + IHL=5
            put16(out, 2, ipLen + udpLen)
            put16(out, 6, 0x4000)  // DF
            out[8] = 64            // TTL
            out[9] = 17            // UDP
            System.arraycopy(src, 0, out, 12, 4)
            System.arraycopy(dst, 0, out, 16, 4)
            put16(out, 10, fold(sum(out, 0, 20, 0)))
        }

        put16(out, ipLen, srcPort)
        put16(out, ipLen + 2, dstPort)
        put16(out, ipLen + 4, udpLen)
        System.arraycopy(payload, 0, out, ipLen + 8, payload.size)

        // checksum الـ UDP: ترويسة وهمية (src+dst+بروتوكول+طول) + المقطع
        var s = sum(src, 0, src.size, 0) + sum(dst, 0, dst.size, 0) + 17 + udpLen
        s = sum(out, ipLen, udpLen, s)
        var ck = fold(s)
        if (ck == 0) ck = 0xFFFF
        put16(out, ipLen + 6, ck)
        return out
    }

    /** يتحقق من صحة checksum الترويسة (IPv4) ومقطع UDP. للاختبارات والتشخيص. */
    fun checksumsValid(pkt: ByteArray): Boolean {
        val v6 = (pkt[0].toInt() ushr 4) == 6
        val ipLen = if (v6) 40 else 20
        val addrLen = if (v6) 16 else 4
        val srcOff = if (v6) 8 else 12
        if (!v6 && fold(sum(pkt, 0, 20, 0)) != 0) return false
        val udpLen = u16(pkt, ipLen + 4)
        var s = sum(pkt, srcOff, addrLen * 2, 0) + 17 + udpLen
        s = sum(pkt, ipLen, udpLen, s)
        return fold(s) == 0
    }

    // ───── أدوات داخلية ─────
    private fun u16(b: ByteArray, off: Int) = ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    private fun put16(b: ByteArray, off: Int, v: Int) {
        b[off] = (v ushr 8).toByte()
        b[off + 1] = v.toByte()
    }

    /** مجموع كلمات 16 بت (مكمل الواحد) قبل الطي. */
    private fun sum(data: ByteArray, off: Int, len: Int, init: Long): Long {
        var s = init
        var i = off
        val end = off + len
        while (i + 1 < end) {
            s += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) s += (data[i].toInt() and 0xFF) shl 8
        return s
    }

    private fun fold(initial: Long): Int {
        var s = initial
        while ((s ushr 16) != 0L) s = (s and 0xFFFF) + (s ushr 16)
        return (s.inv() and 0xFFFF).toInt()
    }
}
