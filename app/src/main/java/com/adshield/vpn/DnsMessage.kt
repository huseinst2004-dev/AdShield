package com.adshield.vpn

/** طريقة الرد على النطاق المحجوب. */
enum class BlockMode(val label: String) {
    SINKHOLE("0.0.0.0"),   // A=0.0.0.0 / AAAA=::
    NXDOMAIN("NXDOMAIN")   // النطاق غير موجود
}

/** تحليل رسائل DNS وبناء ردود الحجب. بلا اعتماد على أندرويد. */
object DnsMessage {

    const val TYPE_A = 1
    const val TYPE_AAAA = 28
    const val TYPE_HTTPS = 65

    class Question(val name: String, val type: Int, val endOffset: Int)

    /** يحلل السؤال الأول في استعلام. يرجع null للردود أو الرسائل التالفة. */
    fun parseQuestion(msg: ByteArray): Question? {
        if (msg.size < 17) return null
        if ((msg[2].toInt() and 0x80) != 0) return null // هذا رد وليس استعلاماً
        if (u16(msg, 4) < 1) return null

        var pos = 12
        val name = StringBuilder()
        while (true) {
            if (pos >= msg.size) return null
            val len = msg[pos].toInt() and 0xFF
            if (len == 0) {
                pos++
                break
            }
            if ((len and 0xC0) != 0) return null // الضغط غير متوقع في قسم السؤال
            if (pos + 1 + len > msg.size) return null
            if (name.isNotEmpty()) name.append('.')
            for (i in 0 until len) name.append((msg[pos + 1 + i].toInt() and 0xFF).toChar())
            pos += 1 + len
        }
        if (pos + 4 > msg.size) return null
        return Question(name.toString().lowercase(), u16(msg, pos), pos + 4)
    }

    /** رد الحجب حسب الوضع. أنواع غير A/AAAA ترجع "بلا بيانات" (NOERROR فارغ). */
    fun buildBlocked(query: ByteArray, q: Question, mode: BlockMode): ByteArray = when (mode) {
        BlockMode.NXDOMAIN -> build(query, q, rcode = 3, answerZeroIp = false, truncated = false)
        BlockMode.SINKHOLE -> build(query, q, rcode = 0, answerZeroIp = true, truncated = false)
    }

    /** NOERROR بلا إجابات: يُستعمل لسجلات HTTPS/SVCB عند تقليل QUIC. */
    fun buildNoData(query: ByteArray, q: Question): ByteArray =
        build(query, q, rcode = 0, answerZeroIp = false, truncated = false)

    /** SERVFAIL عند فشل الخادم الأعلى. */
    fun buildServFail(query: ByteArray, q: Question): ByteArray =
        build(query, q, rcode = 2, answerZeroIp = false, truncated = false)

    /** رد مقتطع (TC) عندما يتجاوز الرد حجم حزمة الـ TUN. */
    fun buildTruncated(query: ByteArray, q: Question): ByteArray =
        build(query, q, rcode = 0, answerZeroIp = false, truncated = true)

    private fun build(query: ByteArray, q: Question, rcode: Int, answerZeroIp: Boolean, truncated: Boolean): ByteArray {
        val answer = answerZeroIp && (q.type == TYPE_A || q.type == TYPE_AAAA)
        val rdLen = if (q.type == TYPE_A) 4 else 16
        val out = ByteArray(q.endOffset + if (answer) 12 + rdLen else 0)

        out[0] = query[0]
        out[1] = query[1]
        val opcodeAndRd = query[2].toInt() and 0x79        // opcode + RD
        out[2] = (0x80 or opcodeAndRd or (if (truncated) 0x02 else 0)).toByte() // QR (+TC)
        out[3] = (0x80 or rcode).toByte()                  // RA + rcode
        out[5] = 1                                         // QDCOUNT
        if (answer) out[7] = 1                             // ANCOUNT
        System.arraycopy(query, 12, out, 12, q.endOffset - 12)

        if (answer) {
            var p = q.endOffset
            out[p++] = 0xC0.toByte(); out[p++] = 0x0C      // مؤشر لاسم السؤال
            out[p++] = (q.type ushr 8).toByte(); out[p++] = q.type.toByte()
            out[p++] = 0; out[p++] = 1                     // CLASS IN
            out[p++] = 0; out[p++] = 0; out[p++] = 0; out[p++] = 60 // TTL = 60 ثانية
            out[p++] = 0; out[p] = rdLen.toByte()          // RDLENGTH، والبيانات أصفار
        }
        return out
    }

    private fun u16(b: ByteArray, off: Int) = ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)
}
