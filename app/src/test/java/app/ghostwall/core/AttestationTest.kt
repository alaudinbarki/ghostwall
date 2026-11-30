package app.ghostwall.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

/** Tiny DER encoder, only for building test records. */
private object Enc {
    fun len(n: Int): ByteArray = when {
        n < 0x80 -> byteArrayOf(n.toByte())
        n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
        else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
    }
    fun tlv(tag: ByteArray, body: ByteArray) = ByteArrayOutputStream().apply { write(tag); write(len(body.size)); write(body) }.toByteArray()
    fun cat(vararg parts: ByteArray) = ByteArrayOutputStream().apply { parts.forEach { write(it) } }.toByteArray()
    fun seq(vararg p: ByteArray) = tlv(byteArrayOf(0x30), cat(*p))
    fun int(v: Int): ByteArray {
        var bytes = java.math.BigInteger.valueOf(v.toLong()).toByteArray()
        return tlv(byteArrayOf(0x02), bytes)
    }
    fun enum(v: Int) = tlv(byteArrayOf(0x0A), byteArrayOf(v.toByte()))
    fun oct(b: ByteArray) = tlv(byteArrayOf(0x04), b)
    fun bool(b: Boolean) = tlv(byteArrayOf(0x01), byteArrayOf(if (b) 0xFF.toByte() else 0))
    /** Context-specific constructed tag with high-tag-number form, e.g. [704]. */
    fun ctx(tag: Int, inner: ByteArray): ByteArray {
        val t = if (tag < 31) byteArrayOf((0xA0 or tag).toByte()) else {
            val groups = ArrayList<Int>()
            var x = tag
            do { groups.add(0, x and 0x7F); x = x shr 7 } while (x > 0)
            byteArrayOf(0xBF.toByte()) + ByteArray(groups.size) { i -> (groups[i] or if (i < groups.size - 1) 0x80 else 0).toByte() }
        }
        return tlv(t, inner)
    }

    fun record(
        challenge: ByteArray, bootState: Int, locked: Boolean, patch: Int, secLevel: Int = 1,
        swPatch: Int? = null,
    ): ByteArray {
        val rot = seq(oct(ByteArray(32) { it.toByte() }), bool(locked), enum(bootState), oct(ByteArray(32)))
        val hw = seq(ctx(704, rot), ctx(705, int(160000)), ctx(706, int(patch)))
        val sw = if (swPatch != null) seq(ctx(706, int(swPatch))) else seq()
        val kd = seq(int(300), enum(secLevel), int(300), enum(secLevel), oct(challenge), oct(ByteArray(0)), sw, hw)
        return oct(kd) // getExtensionValue wraps the value in an OCTET STRING
    }
}

class AttestationTest {
    private val challenge = ByteArray(32) { (it * 7).toByte() }

    @Test fun readsHighTagNumbers() {
        val d = Der(Enc.ctx(704, Enc.int(5)))
        val t = d.next()
        assertEquals(Der.CONTEXT, t.tagClass)
        assertEquals(704, t.tag)
        assertEquals(5L, d.inside(t).let { it.long(it.next()) })
    }

    @Test fun parsesVerifiedLockedPhone() {
        val a = KeyAttestation.parse(Enc.record(challenge, bootState = 0, locked = true, patch = 202605))
        assertEquals(300, a.attestationVersion)
        assertEquals(1, a.securityLevel)
        assertArrayEquals(challenge, a.challenge)
        assertEquals(KeyAttestation.BootState.VERIFIED, a.bootState)
        assertEquals(true, a.deviceLocked)
        assertEquals(202605, a.osPatchLevel)
        assertEquals(160000, a.osVersion)
        assertEquals("00010203", KeyAttestation.hex(a.bootKey!!, 4))
    }

    @Test fun parsesCustomOsAndUnlocked() {
        val custom = KeyAttestation.parse(Enc.record(challenge, bootState = 1, locked = true, patch = 202605))
        assertEquals(KeyAttestation.BootState.SELF_SIGNED, custom.bootState)
        val unlocked = KeyAttestation.parse(Enc.record(challenge, bootState = 2, locked = false, patch = 202605))
        assertEquals(KeyAttestation.BootState.UNVERIFIED, unlocked.bootState)
        assertEquals(false, unlocked.deviceLocked)
    }

    @Test fun hardwareListWinsOverSoftwareList() {
        val a = KeyAttestation.parse(Enc.record(challenge, 0, true, patch = 202605, swPatch = 209912))
        assertEquals(202605, a.osPatchLevel)
    }

    @Test fun rejectsGarbage() {
        val bad = runCatching { KeyAttestation.parse(byteArrayOf(0x04, 0x05, 0x30, 0x7F, 1)) }
        assertTrue(bad.isFailure)
    }

    @Test fun patchMismatch() {
        assertFalse(KeyAttestation.patchMismatch(202605, "2026-05-05"))
        assertTrue(KeyAttestation.patchMismatch(202401, "2026-05-05"))
        assertFalse(KeyAttestation.patchMismatch(null, "2026-05-05"))
        assertFalse(KeyAttestation.patchMismatch(202605, "garbage"))
    }
}

class ShieldCoreTest {
    @Test fun mergeIndexes() {
        val m = HashIndex.merge(listOf(HashIndex.of(longArrayOf(3, 1)), HashIndex.EMPTY, HashIndex.of(longArrayOf(2, 3))))
        assertEquals(3, m.size)
        assertTrue(1L in m && 2L in m && 3L in m)
        assertEquals(0, HashIndex.merge(emptyList()).size)
    }

    @Test fun servfailAndId() {
        val q = byteArrayOf(0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a'.code.toByte(), 3, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(), 0, 0, 1, 0, 1)
        val parsed = Dns.parseQuery(q)!!
        val sf = Dns.servfail(q, 0, parsed)
        assertEquals(0x1234, Ipv4Udp.u16(sf, 0))
        assertEquals(2, Ipv4Udp.u16(sf, 2) and 0xF)
        assertEquals(0, Ipv4Udp.u16(sf, 6))
        val re = Dns.withId(q, q.size, 0)
        assertEquals(0, Ipv4Udp.u16(re, 0))
        assertEquals(q.size, re.size)
    }

    @Test fun appActivityIsBounded() {
        val act = AppActivity()
        for (uid in 0 until AppActivity.MAX_APPS + 50) act.record(10000 + uid, "x.com", false, uid.toLong())
        assertEquals(AppActivity.MAX_APPS, act.snapshot().size)
        assertNull(act.get(10000)) // oldest dropped

        val e = AppActivity.Entry(1)
        e.record("a.com", false, 1); e.record("a.com", false, 2); e.record("ads.com", true, 3)
        repeat(30) { e.record("n$it.com", false, 4) }
        assertEquals(33, e.lookups)
        assertEquals(1, e.blocked)
        assertEquals(AppActivity.RECENT, e.recent().size)
        assertEquals("n29.com", e.recent().first().first)
    }
}

class PermissionAuditTest {
    private fun app(pkg: String, vararg perms: String, system: Boolean = false) = AppFacts(pkg, pkg, system, "com.android.vending", 34,
        perms.map { "android.permission.$it" }.toSet(), true, false, false, false, false, false)

    @Test fun groupsPermissions() {
        val g = AccessGroup.of(setOf("android.permission.CAMERA", "android.permission.ACCESS_COARSE_LOCATION", "android.permission.INTERNET"))
        assertEquals(listOf(AccessGroup.CAMERA, AccessGroup.LOCATION), g)
    }

    @Test fun findsUnusedAppsWithAccess() {
        val now = 100L * 24 * 3_600_000
        val apps = listOf(
            app("old.cam", "CAMERA", "RECORD_AUDIO"),
            app("used.cam", "CAMERA"),
            app("old.nothing", "INTERNET"),
            app("sys.cam", "CAMERA", system = true),
        )
        val used = mapOf("used.cam" to now - 1000)
        val r = UnusedApps.find(apps, used, now)
        assertEquals(listOf("old.cam"), r.map { it.first.packageName })
        assertEquals(listOf(AccessGroup.CAMERA, AccessGroup.MICROPHONE), r[0].second)
    }
}

class DnsFramingTest {
    @Test fun roundTrip() {
        val msg = ByteArray(40) { it.toByte() }
        val out = java.io.ByteArrayOutputStream()
        DnsFraming.write(out, msg)
        val bytes = out.toByteArray()
        assertEquals(42, bytes.size)
        assertEquals(0, bytes[0].toInt()); assertEquals(40, bytes[1].toInt())
        val back = DnsFraming.read(java.io.DataInputStream(java.io.ByteArrayInputStream(bytes)))
        assertArrayEquals(msg, back)
    }

    @Test fun rejectsShortAndTruncated() {
        assertTrue(runCatching { DnsFraming.read(java.io.DataInputStream(java.io.ByteArrayInputStream(byteArrayOf(0, 5, 1, 2, 3, 4, 5)))) }.isFailure)
        assertTrue(runCatching { DnsFraming.read(java.io.DataInputStream(java.io.ByteArrayInputStream(byteArrayOf(0, 20, 1, 2)))) }.isFailure)
    }
}

class TtlTest {
    /** Answer for a.com: 1 question, 1 A answer (TTL 300, compressed name), 1 OPT record. */
    private fun answer(): ByteArray {
        val h = byteArrayOf(0x12, 0x34, 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 1, 0, 0, 0, 1)
        val q = byteArrayOf(1, 'a'.code.toByte(), 3, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(), 0, 0, 1, 0, 1)
        val a = byteArrayOf(0xC0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0x01, 0x2C, 0, 4, 1, 2, 3, 4)
        val opt = byteArrayOf(0, 0, 41, 0x10, 0, 0, 0, 0x80.toByte(), 0, 0, 0)
        return h + q + a + opt
    }

    @Test fun capsAnswerTtlButNotOpt() {
        val m = answer()
        assertTrue(Dns.capTtl(m, m.size, 0))
        val ttlAt = 12 + 11 + 2 + 4
        assertEquals(0, Ipv4Udp.u16(m, ttlAt)); assertEquals(0, Ipv4Udp.u16(m, ttlAt + 2))
        val optFlagsAt = 12 + 11 + 16 + 1 + 4
        assertEquals(0x8000, Ipv4Udp.u16(m, optFlagsAt + 2)) // OPT "TTL" (flags, DO bit) untouched
    }

    @Test fun keepsLowerTtlAndRejectsTruncated() {
        val m = answer()
        assertTrue(Dns.capTtl(m, m.size, 3600))
        assertEquals(300, Ipv4Udp.u16(m, 12 + 11 + 2 + 4 + 2))
        assertFalse(Dns.capTtl(m, 30, 0))
    }

    @Test fun blockedResponseTtl() {
        val q = byteArrayOf(0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a'.code.toByte(), 0, 0, 1, 0, 1)
        val r = Dns.blockedResponse(q, 0, Dns.parseQuery(q)!!, ttl = 0)
        assertEquals(0, Ipv4Udp.u16(r, r.size - 8))
    }
}

class StalkerwareTest {
    private val sample = """
        # comment
        TheTruthSpy	stalkerware	com.thetruth,com.spyzee	31A6ECECD97CF39BC4126B8745CD94A7C30BF81C
        Hoverwatch	stalkerware	com.android.core.mngi	
        broken line
    """.trimIndent()

    @Test fun matchesByPackageAndCertificate() {
        val idx = StalkerwareIndex.parse(sample)
        assertEquals("TheTruthSpy", idx.match("com.spyzee", emptyList()))
        assertEquals("Hoverwatch", idx.match("com.android.core.mngi", emptyList()))
        // Renamed app, same signing key: still caught.
        assertEquals("TheTruthSpy", idx.match("com.renamed.app", listOf("31a6ececd97cf39bc4126b8745cd94a7c30bf81c")))
        assertNull(idx.match("org.fdroid.fdroid", listOf("0000000000000000000000000000000000000000")))
        assertEquals(2, idx.families)
    }

    @Test fun stalkerwareIsMalwareVerdict() {
        val f = AppFacts("com.renamed.app", "System Update", false, "com.android.vending", 34, emptySet(), false, false,
            false, false, false, false, stalkerware = "TheTruthSpy")
        val a = RiskEngine.assess(f)
        assertEquals(Verdict.MALWARE, a.verdict)
        assertEquals(100, a.reasons.first().weight)
    }
}

class TamperTest {
    @Test fun findsHookingLibraries() {
        val clean = sequenceOf("7f0000-7f1000 r-xp 00000000 fe:00 123 /system/lib64/libc.so",
            "7f2000-7f3000 r--p 00000000 fe:00 124 /data/app/~~x/app.ghostwall/base.apk")
        assertTrue(Tamper.hooksIn(clean).isEmpty())
        val hooked = sequenceOf("7f4000-7f5000 r-xp 0 fe:00 9 /data/local/tmp/frida-agent-64.so",
            "7f6000-7f7000 r-xp 0 fe:00 9 /system/framework/XposedBridge.jar")
        assertEquals(setOf("frida", "xposed"), Tamper.hooksIn(hooked))
    }

    @Test fun readsTracerPid() {
        assertEquals(0, Tamper.tracerPid("Name:\tapp\nState:\tS\nTracerPid:\t0\nUid:\t10193\n"))
        assertEquals(4242, Tamper.tracerPid("TracerPid:\t4242\n"))
        assertEquals(0, Tamper.tracerPid("garbage"))
    }
}
