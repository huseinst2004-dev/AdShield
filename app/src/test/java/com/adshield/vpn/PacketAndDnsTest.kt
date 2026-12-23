package com.adshield.vpn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PacketAndDnsTest {

    /** استعلام DNS قياسي لاسم ونوع معينين. */
    private fun dnsQuery(name: String, type: Int, id: Int = 0x1234): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        out.write(id ushr 8); out.write(id and 0xFF)
        out.write(0x01); out.write(0x00)            // RD
        out.write(0); out.write(1)                  // QDCOUNT=1
        repeat(6) { out.write(0) }
        name.split('.').forEach { l -> out.write(l.length); out.write(l.toByteArray()) }
        out.write(0)
        out.write(type ushr 8); out.write(type and 0xFF)
        out.write(0); out.write(1)
        return out.toByteArray()
    }

    private val v4Client = byteArrayOf(10, 111, 222.toByte(), 2)
    private val v4Dns = byteArrayOf(10, 111, 222.toByte(), 1)
    private val v6Client = ByteArray(16) { if (it == 0) 0xfd.toByte() else if (it == 15) 2 else 0 }
    private val v6Dns = ByteArray(16) { if (it == 0) 0xfd.toByte() else if (it == 15) 1 else 0 }

    // ───────── DnsMessage ─────────
    @Test fun parsesQuestion() {
        val q = DnsMessage.parseQuestion(dnsQuery("Ads.Example.com", DnsMessage.TYPE_A))!!
        assertEquals("ads.example.com", q.name)
        assertEquals(DnsMessage.TYPE_A, q.type)
    }

    @Test fun rejectsResponsesAndGarbage() {
        val resp = dnsQuery("a.com", 1).also { it[2] = (it[2].toInt() or 0x80).toByte() }
        assertNull(DnsMessage.parseQuestion(resp))
        assertNull(DnsMessage.parseQuestion(ByteArray(5)))
        assertNull(DnsMessage.parseQuestion(dnsQuery("a.com", 1).copyOf(14))) // مبتور
    }

    @Test fun sinkholeAnswersZeroAddressForA() {
        val query = dnsQuery("ads.example.com", DnsMessage.TYPE_A)
        val q = DnsMessage.parseQuestion(query)!!
        val r = DnsMessage.buildBlocked(query, q, BlockMode.SINKHOLE)
        assertEquals(0x12, r[0].toInt()); assertEquals(0x34, r[1].toInt()) // نفس المعرّف
        assertTrue((r[2].toInt() and 0x80) != 0)                            // QR
        assertEquals(0, r[3].toInt() and 0x0F)                              // NOERROR
        assertEquals(1, r[7].toInt())                                       // ANCOUNT
        assertArrayEquals(ByteArray(4), r.copyOfRange(r.size - 4, r.size))  // 0.0.0.0
    }

    @Test fun sinkholeAnswersZeroAddressForAAAA() {
        val query = dnsQuery("ads.example.com", DnsMessage.TYPE_AAAA)
        val r = DnsMessage.buildBlocked(query, DnsMessage.parseQuestion(query)!!, BlockMode.SINKHOLE)
        assertEquals(1, r[7].toInt())
        assertArrayEquals(ByteArray(16), r.copyOfRange(r.size - 16, r.size))
    }

    @Test fun nxdomainModeHasNoAnswer() {
        val query = dnsQuery("ads.example.com", DnsMessage.TYPE_A)
        val r = DnsMessage.buildBlocked(query, DnsMessage.parseQuestion(query)!!, BlockMode.NXDOMAIN)
        assertEquals(3, r[3].toInt() and 0x0F)
        assertEquals(0, r[7].toInt())
    }

    @Test fun httpsRecordGetsNoData() {
        val query = dnsQuery("example.com", DnsMessage.TYPE_HTTPS)
        val r = DnsMessage.buildNoData(query, DnsMessage.parseQuestion(query)!!)
        assertEquals(0, r[3].toInt() and 0x0F)
        assertEquals(0, r[7].toInt())
    }

    @Test fun truncatedAndServFailFlags() {
        val query = dnsQuery("a.com", 1)
        val q = DnsMessage.parseQuestion(query)!!
        assertTrue((DnsMessage.buildTruncated(query, q)[2].toInt() and 0x02) != 0)
        assertEquals(2, DnsMessage.buildServFail(query, q)[3].toInt() and 0x0F)
    }

    // ───────── PacketParser ─────────
    @Test fun ipv4RoundTripWithValidChecksums() {
        val dns = dnsQuery("ads.example.com", 1)
        val raw = PacketParser.buildUdp(4, v4Client, v4Dns, 40000, 53, dns)
        val pkt = PacketParser.parse(raw, raw.size)
        assertNotNull(pkt)
        assertEquals(40000, pkt!!.srcPort)
        assertEquals(53, pkt.dstPort)
        assertArrayEquals(dns, pkt.dns)

        val reply = PacketParser.buildResponse(pkt, byteArrayOf(1, 2, 3, 4, 5)) // طول فردي لاختبار الحشو
        assertTrue(PacketParser.checksumsValid(reply))
        // العناوين والمنافذ معكوسة
        assertArrayEquals(v4Dns, reply.copyOfRange(12, 16))
        assertArrayEquals(v4Client, reply.copyOfRange(16, 20))
        assertEquals(53, ((reply[20].toInt() and 0xFF) shl 8) or (reply[21].toInt() and 0xFF))
    }

    @Test fun ipv6RoundTripWithValidChecksums() {
        val dns = dnsQuery("ads.example.com", 28)
        val raw = PacketParser.buildUdp(6, v6Client, v6Dns, 41000, 53, dns)
        val pkt = PacketParser.parse(raw, raw.size)!!
        assertEquals(6, pkt.ipVersion)
        assertArrayEquals(dns, pkt.dns)
        val reply = PacketParser.buildResponse(pkt, dns)
        assertTrue(PacketParser.checksumsValid(reply))
        assertArrayEquals(v6Dns, reply.copyOfRange(8, 24))
    }

    @Test fun ignoresNonDnsAndNonUdp() {
        val notDns = PacketParser.buildUdp(4, v4Client, v4Dns, 40000, 443, dnsQuery("a.com", 1))
        assertNull(PacketParser.parse(notDns, notDns.size))

        val tcp = PacketParser.buildUdp(4, v4Client, v4Dns, 40000, 53, dnsQuery("a.com", 1))
        tcp[9] = 6 // TCP
        assertNull(PacketParser.parse(tcp, tcp.size))
        assertNull(PacketParser.parse(ByteArray(10), 10))
    }

    @Test fun ignoresFragmentedIpv4() {
        val raw = PacketParser.buildUdp(4, v4Client, v4Dns, 40000, 53, dnsQuery("a.com", 1))
        raw[6] = (raw[6].toInt() or 0x20).toByte() // More Fragments
        assertNull(PacketParser.parse(raw, raw.size))
    }
}
