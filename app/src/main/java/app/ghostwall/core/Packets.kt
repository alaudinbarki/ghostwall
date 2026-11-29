package app.ghostwall.core

/**
 * Just enough IPv4 + UDP + DNS to run a local DNS filter on a VPN tun interface.
 * Everything works on caller-owned byte arrays; nothing here allocates per packet
 * except the response array that is written back to the tun.
 */
class UdpPacket(
    val srcAddr: ByteArray,
    val dstAddr: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    /** Payload lives in the original buffer at [payloadOffset] for [payloadLength] bytes. */
    val buffer: ByteArray,
    val payloadOffset: Int,
    val payloadLength: Int,
) {
    fun payload(): ByteArray = buffer.copyOfRange(payloadOffset, payloadOffset + payloadLength)
}

object Ipv4Udp {
    private const val PROTO_UDP = 17

    /** Parses an IPv4/UDP datagram from [buf]; returns null for anything else. */
    fun parse(buf: ByteArray, len: Int): UdpPacket? {
        if (len < 28) return null
        val b0 = buf[0].toInt() and 0xFF
        if (b0 shr 4 != 4) return null
        val ihl = (b0 and 0x0F) * 4
        if (ihl < 20 || len < ihl + 8) return null
        if ((buf[9].toInt() and 0xFF) != PROTO_UDP) return null
        val flagsFrag = u16(buf, 6)
        if (flagsFrag and 0x3FFF != 0) return null // fragmented: DNS queries never are
        val total = u16(buf, 2).coerceAtMost(len)
        val udpLen = u16(buf, ihl + 4)
        if (udpLen < 8 || ihl + udpLen > total) return null
        return UdpPacket(
            srcAddr = buf.copyOfRange(12, 16),
            dstAddr = buf.copyOfRange(16, 20),
            srcPort = u16(buf, ihl),
            dstPort = u16(buf, ihl + 2),
            buffer = buf,
            payloadOffset = ihl + 8,
            payloadLength = udpLen - 8,
        )
    }

    /** Builds the reply datagram: addresses and ports swapped, [payload] inside. */
    fun reply(to: UdpPacket, payload: ByteArray, payloadLen: Int = payload.size): ByteArray {
        val total = 20 + 8 + payloadLen
        val out = ByteArray(total)
        out[0] = 0x45
        put16(out, 2, total)
        put16(out, 6, 0x4000) // don't fragment
        out[8] = 64 // TTL
        out[9] = PROTO_UDP.toByte()
        System.arraycopy(to.dstAddr, 0, out, 12, 4)
        System.arraycopy(to.srcAddr, 0, out, 16, 4)
        put16(out, 10, checksum(out, 0, 20))
        put16(out, 20, to.dstPort)
        put16(out, 22, to.srcPort)
        put16(out, 24, 8 + payloadLen)
        // UDP checksum 0 = "not computed", valid for IPv4 (RFC 768).
        System.arraycopy(payload, 0, out, 28, payloadLen)
        return out
    }

    fun checksum(b: ByteArray, off: Int, len: Int): Int {
        var sum = 0L
        var i = off
        while (i < off + len - 1) { sum += u16(b, i); i += 2 }
        if (len % 2 == 1) sum += (b[off + len - 1].toInt() and 0xFF) shl 8
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv().toInt() and 0xFFFF
    }

    fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)
    fun put16(b: ByteArray, o: Int, v: Int) { b[o] = (v shr 8).toByte(); b[o + 1] = v.toByte() }
}

class DnsQuery(val id: Int, val name: String, val type: Int, val questionEnd: Int)

object Dns {
    const val TYPE_A = 1
    const val TYPE_AAAA = 28
    private const val CLASS_IN = 1
    private const val BLOCKED_TTL = 60

    /** Parses the first question of a standard DNS query. Null for responses or junk. */
    fun parseQuery(msg: ByteArray, off: Int = 0, len: Int = msg.size): DnsQuery? {
        if (len < 17) return null
        val flags = Ipv4Udp.u16(msg, off + 2)
        if (flags and 0x8000 != 0) return null // QR=1: a response, not a query
        if ((flags shr 11) and 0xF != 0) return null // only standard QUERY opcode
        if (Ipv4Udp.u16(msg, off + 4) < 1) return null
        val sb = StringBuilder(64)
        var p = off + 12
        val end = off + len
        while (true) {
            if (p >= end) return null
            val l = msg[p].toInt() and 0xFF
            if (l == 0) { p++; break }
            if (l and 0xC0 != 0) return null // compression is not used in a question
            if (p + 1 + l > end || sb.length + l + 1 > 253) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 1..l) {
                var c = msg[p + i].toInt() and 0xFF
                if (c in 'A'.code..'Z'.code) c += 32
                sb.append(c.toChar())
            }
            p += 1 + l
        }
        if (p + 4 > end) return null
        val type = Ipv4Udp.u16(msg, p)
        return DnsQuery(Ipv4Udp.u16(msg, off), sb.toString(), type, p + 4 - off)
    }

    /** SERVFAIL for a query we could not answer (upstream unreachable). Apps retry or fail fast. */
    fun servfail(query: ByteArray, off: Int, q: DnsQuery): ByteArray {
        val out = ByteArray(q.questionEnd)
        System.arraycopy(query, off, out, 0, q.questionEnd)
        val rd = Ipv4Udp.u16(query, off + 2) and 0x0100
        Ipv4Udp.put16(out, 2, 0x8000 or rd or 0x0080 or 2) // QR, RD, RA, RCODE=2
        Ipv4Udp.put16(out, 4, 1)
        for (o in intArrayOf(6, 8, 10)) Ipv4Udp.put16(out, o, 0)
        return out
    }

    fun idOf(msg: ByteArray) = Ipv4Udp.u16(msg, 0)

    /**
     * Lowers every record's TTL in a DNS answer to at most [max] seconds, in place.
     * Android keeps one DNS cache for all apps; TTL 0 stops it caching, so an app that is cut
     * off can't read answers fetched by other apps. Leaves EDNS (OPT) records alone. Returns
     * false (message untouched past the error point) if the message is malformed.
     */
    fun capTtl(msg: ByteArray, len: Int, max: Int): Boolean {
        if (len < 12) return false
        val qd = Ipv4Udp.u16(msg, 4)
        val rr = Ipv4Udp.u16(msg, 6) + Ipv4Udp.u16(msg, 8) + Ipv4Udp.u16(msg, 10)
        var p = 12
        repeat(qd) { p = skipName(msg, p, len); if (p < 0 || p + 4 > len) return false; p += 4 }
        repeat(rr) {
            p = skipName(msg, p, len)
            if (p < 0 || p + 10 > len) return false
            val type = Ipv4Udp.u16(msg, p)
            if (type != 41) {
                val ttl = (Ipv4Udp.u16(msg, p + 4).toLong() shl 16) or Ipv4Udp.u16(msg, p + 6).toLong()
                if (ttl > max) { Ipv4Udp.put16(msg, p + 4, (max ushr 16) and 0xFFFF); Ipv4Udp.put16(msg, p + 6, max and 0xFFFF) }
            }
            val rdlen = Ipv4Udp.u16(msg, p + 8)
            p += 10 + rdlen
            if (p > len) return false
        }
        return true
    }

    /** Offset just past a (possibly compressed) name, or -1. */
    private fun skipName(msg: ByteArray, start: Int, len: Int): Int {
        var p = start
        while (p < len) {
            val l = msg[p].toInt() and 0xFF
            if (l == 0) return p + 1
            if (l and 0xC0 == 0xC0) return if (p + 2 <= len) p + 2 else -1
            if (l and 0xC0 != 0) return -1
            p += 1 + l
        }
        return -1
    }

    /** Copies [msg] with its 16-bit ID replaced (DoH asks with ID 0 so answers cache well). */
    fun withId(msg: ByteArray, len: Int, id: Int): ByteArray {
        val out = msg.copyOf(len)
        if (len >= 2) Ipv4Udp.put16(out, 0, id)
        return out
    }

    /**
     * The answer for a blocked name: A -> 0.0.0.0, AAAA -> ::, anything else -> empty
     * NOERROR. A null address makes the app fail fast instead of retrying, which is what
     * Pi-hole does by default.
     */
    fun blockedResponse(query: ByteArray, off: Int, q: DnsQuery, ttl: Int = BLOCKED_TTL): ByteArray {
        val addrLen = when (q.type) { TYPE_A -> 4; TYPE_AAAA -> 16; else -> 0 }
        val answerLen = if (addrLen > 0) 12 + addrLen else 0
        val out = ByteArray(q.questionEnd + answerLen)
        System.arraycopy(query, off, out, 0, q.questionEnd)
        val rd = Ipv4Udp.u16(query, off + 2) and 0x0100
        Ipv4Udp.put16(out, 2, 0x8000 or rd or 0x0080) // QR, RD copied, RA
        Ipv4Udp.put16(out, 4, 1)
        Ipv4Udp.put16(out, 6, if (addrLen > 0) 1 else 0)
        Ipv4Udp.put16(out, 8, 0)
        Ipv4Udp.put16(out, 10, 0)
        if (addrLen > 0) {
            var p = q.questionEnd
            Ipv4Udp.put16(out, p, 0xC00C); p += 2 // pointer to the question name
            Ipv4Udp.put16(out, p, q.type); p += 2
            Ipv4Udp.put16(out, p, CLASS_IN); p += 2
            Ipv4Udp.put16(out, p, 0); Ipv4Udp.put16(out, p + 2, ttl); p += 4
            Ipv4Udp.put16(out, p, addrLen) // rdata is already all zeros
        }
        return out
    }
}

/** DNS-over-TLS framing (RFC 7858): each message is preceded by its 2-byte length. */
object DnsFraming {
    fun write(out: java.io.OutputStream, msg: ByteArray) {
        require(msg.size in 1..65535)
        val buf = ByteArray(2 + msg.size)
        buf[0] = (msg.size shr 8).toByte(); buf[1] = msg.size.toByte()
        System.arraycopy(msg, 0, buf, 2, msg.size)
        out.write(buf) // one write: header and body leave in the same TLS record
        out.flush()
    }

    fun read(input: java.io.DataInputStream): ByteArray {
        val n = input.readUnsignedShort()
        require(n >= 12) { "DNS answer too short" }
        return ByteArray(n).also { input.readFully(it) }
    }
}

