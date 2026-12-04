package app.ghostwall.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class HashIndexTest {
    @Test fun sortsDedupesAndFinds() {
        val idx = HashIndex.of(longArrayOf(5, 1, 5, 3, 1))
        assertEquals(3, idx.size)
        assertTrue(3L in idx)
        assertFalse(4L in idx)
    }

    @Test fun roundTripsThroughDisk() {
        val f = File.createTempFile("gwtest", ".bin")
        HashIndex.of(longArrayOf(Long.MIN_VALUE, -1, 0, 42, Long.MAX_VALUE)).writeTo(f)
        val back = HashIndex.readFrom(f)!!
        assertEquals(5, back.size)
        assertTrue(Long.MIN_VALUE in back && 42L in back && Long.MAX_VALUE in back)
        f.writeBytes(byteArrayOf(1, 2, 3))
        assertNull(HashIndex.readFrom(f))
        f.delete()
    }

    @Test fun fnvIsCaseInsensitiveAndSubstringEqual() {
        assertEquals(HashIndex.fnv("example.com"), HashIndex.fnv("EXAMPLE.com"))
        assertEquals(HashIndex.fnv("example.com"), HashIndex.fnv("ads.example.com", 4))
    }

    @Test fun sha256Prefix() {
        val hex = "0123456789abcdef" + "0".repeat(48)
        assertEquals(0x0123456789abcdefL, HashIndex.sha256Prefix(hex))
        assertNull(HashIndex.sha256Prefix("xyz"))
        assertNull(HashIndex.sha256Prefix("g".repeat(64)))
        val digest = byteArrayOf(0x01, 0x23, 0x45, 0x67, 0x89.toByte(), 0xab.toByte(), 0xcd.toByte(), 0xef.toByte())
        assertEquals(0x0123456789abcdefL, HashIndex.sha256Prefix(digest))
    }
}

class DomainMatcherTest {
    private fun idx(vararg d: String) = HashIndex.of(LongArray(d.size) { HashIndex.fnv(d[it]) })

    @Test fun exactListMatchesOnlyThatHost() {
        val m = DomainMatcher(idx("ads.example.com"), HashIndex.EMPTY)
        assertTrue(m.isBlocked("ads.example.com"))
        assertTrue(m.isBlocked("ads.example.com."))
        assertFalse(m.isBlocked("example.com"))
        assertFalse(m.isBlocked("x.ads.example.com"))
    }

    @Test fun wildcardListCoversSubdomains() {
        val m = DomainMatcher(HashIndex.EMPTY, idx("doubleclick.net"))
        assertTrue(m.isBlocked("doubleclick.net"))
        assertTrue(m.isBlocked("ad.g.doubleclick.net"))
        assertFalse(m.isBlocked("notdoubleclick.net"))
        assertFalse(m.isBlocked("net"))
    }

    @Test fun allowlistWins() {
        val m = DomainMatcher(idx("cdn.tracker.io"), idx("tracker.io"), setOf("cdn.tracker.io"))
        assertFalse(m.isBlocked("cdn.tracker.io"))
        assertFalse(m.isBlocked("img.cdn.tracker.io"))
        assertTrue(m.isBlocked("pixel.tracker.io"))
    }
}

class HostsParserTest {
    private fun parse(line: String) = mutableListOf<String>().also { out -> HostsParser.parseLine(line) { out += it } }

    @Test fun readsCommonFormats() {
        assertEquals(listOf("ads.example.com"), parse("0.0.0.0 ads.example.com"))
        assertEquals(listOf("a.com", "b.com"), parse("127.0.0.1\ta.com b.com # two"))
        assertEquals(listOf("ads.example.com"), parse("ADS.Example.com."))
        assertEquals(listOf("tracker.io"), parse("||tracker.io^"))
        assertEquals(listOf("x.y.com"), parse(":: x.y.com"))
    }

    @Test fun skipsNoise() {
        assertTrue(parse("# comment").isEmpty())
        assertTrue(parse("127.0.0.1 localhost").isEmpty())
        assertTrue(parse("0.0.0.0 0.0.0.0").isEmpty())
        assertTrue(parse("! adblock comment").isEmpty())
        assertTrue(parse("||tracker.io^\$third-party").isEmpty())
        assertTrue(parse("example.com##.banner").isEmpty())
        assertTrue(parse("example.com#@#.banner").isEmpty())
        assertEquals(listOf("ads.example.com"), parse("0.0.0.0 ads.example.com #comment"))
        assertTrue(parse("192.168.1.1").isEmpty())
        assertTrue(parse("bad..domain.com").isEmpty())
    }

    @Test fun parsesWholeFile() {
        val text = "# header\n0.0.0.0 a.com\n0.0.0.0 a.com\n0.0.0.0 b.com\n"
        val idx = HostsParser.parse(text.reader().buffered())
        assertEquals(2, idx.size)
        assertTrue(HashIndex.fnv("b.com") in idx)
    }
}

class PacketTest {
    /** A real-shaped DNS query for [name] with type [type], id 0x1234, RD set. */
    private fun dnsQuery(name: String, type: Int = Dns.TYPE_A): ByteArray {
        val q = ArrayList<Byte>()
        listOf(0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0).forEach { q += it.toByte() }
        for (label in name.split('.')) { q += label.length.toByte(); label.forEach { q += it.code.toByte() } }
        q += 0; q += (type shr 8).toByte(); q += type.toByte(); q += 0; q += 1
        return q.toByteArray()
    }

    private fun ipUdp(payload: ByteArray): ByteArray {
        val src = UdpPacket(byteArrayOf(192.toByte(), 0, 2, 2), byteArrayOf(10, 0, 0, 5), 53, 40000, payload, 0, payload.size)
        // reply() swaps, so this builds a packet from 10.0.0.5:40000 to 192.0.2.2:53
        return Ipv4Udp.reply(src, payload)
    }

    @Test fun parsesAndRepliesUdp() {
        val payload = dnsQuery("ads.example.com")
        val pkt = ipUdp(payload)
        assertEquals(0, Ipv4Udp.checksum(pkt, 0, 20)) // a valid header sums to zero
        val udp = Ipv4Udp.parse(pkt, pkt.size)!!
        assertEquals(40000, udp.srcPort)
        assertEquals(53, udp.dstPort)
        assertArrayEquals(byteArrayOf(192.toByte(), 0, 2, 2), udp.dstAddr)
        assertArrayEquals(payload, udp.payload())

        val back = Ipv4Udp.reply(udp, byteArrayOf(9, 9))
        val parsed = Ipv4Udp.parse(back, back.size)!!
        assertEquals(53, parsed.srcPort)
        assertEquals(40000, parsed.dstPort)
        assertArrayEquals(udp.srcAddr, parsed.dstAddr)
    }

    @Test fun rejectsNonUdpAndShortPackets() {
        val pkt = ipUdp(dnsQuery("a.com"))
        assertNull(Ipv4Udp.parse(pkt, 10))
        pkt[9] = 6 // TCP
        assertNull(Ipv4Udp.parse(pkt, pkt.size))
    }

    @Test fun parsesDnsQuestion() {
        val q = Dns.parseQuery(dnsQuery("Ads.Example.COM", Dns.TYPE_AAAA))
        assertNotNull(q)
        assertEquals("ads.example.com", q!!.name)
        assertEquals(Dns.TYPE_AAAA, q.type)
        assertEquals(0x1234, q.id)
    }

    @Test fun ignoresDnsResponses() {
        val r = dnsQuery("a.com"); r[2] = 0x81.toByte()
        assertNull(Dns.parseQuery(r))
    }

    @Test fun blockedAnswerIsWellFormed() {
        val raw = dnsQuery("ads.example.com")
        val q = Dns.parseQuery(raw)!!
        val resp = Dns.blockedResponse(raw, 0, q)
        assertEquals(0x1234, Ipv4Udp.u16(resp, 0))
        assertEquals(0x8180, Ipv4Udp.u16(resp, 2)) // QR + RD + RA, NOERROR
        assertEquals(1, Ipv4Udp.u16(resp, 6))      // one answer
        assertEquals(q.questionEnd + 16, resp.size)
        assertEquals(0xC00C, Ipv4Udp.u16(resp, q.questionEnd))
        assertEquals(4, Ipv4Udp.u16(resp, resp.size - 6))
        assertTrue(resp.takeLast(4).all { it == 0.toByte() })

        val mx = dnsQuery("ads.example.com", 15)
        val noData = Dns.blockedResponse(mx, 0, Dns.parseQuery(mx)!!)
        assertEquals(0, Ipv4Udp.u16(noData, 6))
    }
}

class RiskEngineTest {
    private fun facts(
        perms: Set<String> = emptySet(), installer: String? = "com.android.vending",
        system: Boolean = false, a11y: Boolean = false, hash: Boolean = false, launcher: Boolean = true,
    ) = AppFacts("x.y", "X", system, installer, 34, perms.map { "android.permission.$it" }.toSet(),
        launcher, false, a11y, false, false, hash)

    @Test fun storeAppWithNormalPermissionsIsOk() {
        assertEquals(Verdict.OK, RiskEngine.assess(facts(setOf("INTERNET", "CAMERA"))).verdict)
    }

    @Test fun sideloadedSmsStealerIsHigh() {
        val a = RiskEngine.assess(facts(setOf("INTERNET", "READ_SMS", "SYSTEM_ALERT_WINDOW"), installer = null, a11y = true, launcher = false))
        assertEquals(Verdict.HIGH, a.verdict)
        assertEquals("Accessibility service is on", a.reasons.first().title)
    }

    @Test fun hashMatchIsMalwareEvenForSystemApps() {
        assertEquals(Verdict.MALWARE, RiskEngine.assess(facts(system = true, hash = true)).verdict)
    }

    @Test fun systemAppsSkipPermissionRules() {
        val a = RiskEngine.assess(facts(setOf("INTERNET", "READ_SMS"), installer = null, system = true))
        assertEquals(0, a.score)
    }

    @Test fun apkFileIsNotBlamedForBeingAFile() {
        val f = facts(setOf("INTERNET", "READ_SMS"), installer = null, launcher = false)
        val installed = RiskEngine.assess(f).reasons.map { it.title }
        val file = RiskEngine.assess(f, fromFile = true).reasons.map { it.title }
        assertTrue("Installed from outside an app store" in installed)
        assertFalse("Installed from outside an app store" in file)
        assertFalse("No icon in the app drawer" in file)
        assertTrue("Reads SMS and uses the internet" in file)
    }
}

class SmallTest {
    @Test fun memInfo() {
        val m = MemInfo.parse("MemTotal:        3809112 kB\nMemAvailable:    1834220 kB\nbad line\n")
        assertEquals(3809112L, m["MemTotal"])
        assertEquals(1834220L, m["MemAvailable"])
    }

    @Test fun unlockPolicy() {
        val e = mutableListOf(1L to true, 2L to false, 3L to false)
        assertFalse(UnlockPolicy.shouldAlert(e))
        e += 4L to false
        assertTrue(UnlockPolicy.shouldAlert(e))
        assertEquals(3, UnlockPolicy.failureStreak(e))
        e += 5L to true
        assertEquals(0, UnlockPolicy.failureStreak(e))
        assertEquals(2, UnlockPolicy.failuresSince(e, 3))
    }

    @Test fun formatting() {
        assertEquals("512 B", Fmt.bytes(512))
        assertEquals("1.5 KB", Fmt.bytes(1536))
        assertEquals("3.6 GB", Fmt.bytes(3_809_112L * 1024))
        assertEquals("2h 5m", Fmt.duration(125 * 60_000L))
        assertEquals(6, Fmt.monthsSince("2026-05-05", 2026, 11))
        assertNull(Fmt.monthsSince("garbage", 2026, 11))
    }
}
