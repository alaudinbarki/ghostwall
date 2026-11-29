package app.ghostwall.core

/**
 * Minimal DER reader: just enough ASN.1 to read Android's key attestation record.
 * Works on a slice of a byte array; allocates only the small Tlv objects it returns.
 */
class Der(private val buf: ByteArray, private var pos: Int = 0, private val end: Int = buf.size) {

    class Tlv(val tagClass: Int, val constructed: Boolean, val tag: Int, val start: Int, val len: Int)

    fun hasNext() = pos < end

    fun next(): Tlv {
        require(pos < end) { "DER: no more elements" }
        var b = u8()
        val cls = b ushr 6
        val cons = b and 0x20 != 0
        var tag = b and 0x1F
        if (tag == 0x1F) { // high-tag-number form, e.g. [704] is BF 85 40
            tag = 0
            do { b = u8(); tag = (tag shl 7) or (b and 0x7F); require(tag < (1 shl 21)) } while (b and 0x80 != 0)
        }
        var len = u8()
        if (len and 0x80 != 0) {
            val n = len and 0x7F
            require(n in 1..3) { "DER: bad length" }
            len = 0
            repeat(n) { len = (len shl 8) or u8() }
        }
        require(len >= 0 && pos + len <= end) { "DER: length past end" }
        val t = Tlv(cls, cons, tag, pos, len)
        pos += len
        return t
    }

    private fun u8(): Int { require(pos < end) { "DER: truncated" }; return buf[pos++].toInt() and 0xFF }

    fun inside(t: Tlv) = Der(buf, t.start, t.start + t.len)
    fun bytes(t: Tlv): ByteArray = buf.copyOfRange(t.start, t.start + t.len)
    fun bool(t: Tlv) = t.len > 0 && buf[t.start].toInt() != 0

    /** Two's-complement big-endian integer, up to 8 bytes (INTEGER and ENUMERATED). */
    fun long(t: Tlv): Long {
        require(t.len in 1..9) { "DER: integer too long" }
        var v = if (buf[t.start] < 0) -1L else 0L
        for (i in t.start until t.start + t.len) v = (v shl 8) or (buf[i].toLong() and 0xFF)
        return v
    }

    companion object {
        const val UNIVERSAL = 0
        const val CONTEXT = 2
        const val BOOLEAN = 1
        const val INTEGER = 2
        const val OCTET_STRING = 4
        const val ENUMERATED = 10
        const val SEQUENCE = 16
    }
}

/** What the phone's secure hardware says about the software it booted. */
class KeyAttestation(
    val attestationVersion: Int,
    /** 0 = software, 1 = TEE (secure area of the main chip), 2 = StrongBox (separate chip). */
    val securityLevel: Int,
    val challenge: ByteArray,
    val bootState: BootState?,
    val deviceLocked: Boolean?,
    val bootKey: ByteArray?,
    val osVersion: Int?,
    /** YYYYMM, e.g. 202605. */
    val osPatchLevel: Int?,
) {
    enum class BootState { VERIFIED, SELF_SIGNED, UNVERIFIED, FAILED }

    companion object {
        const val OID = "1.3.6.1.4.1.11129.2.1.17"
        private const val TAG_ROOT_OF_TRUST = 704
        private const val TAG_OS_VERSION = 705
        private const val TAG_OS_PATCH = 706

        /**
         * Parses the value returned by X509Certificate.getExtensionValue(OID): an OCTET STRING
         * wrapping the KeyDescription SEQUENCE. Values from the hardware-enforced list win over
         * the software list, which an attacker with OS control could influence.
         */
        fun parse(extensionValue: ByteArray): KeyAttestation {
            val outer = Der(extensionValue)
            val oct = outer.next()
            require(oct.tag == Der.OCTET_STRING) { "Attestation: expected OCTET STRING" }
            val seqTlv = outer.inside(oct).let { d -> d.next().also { require(it.tag == Der.SEQUENCE) } }
            val d = Der(extensionValue, seqTlv.start, seqTlv.start + seqTlv.len)
            val version = d.long(d.next()).toInt()
            val secLevel = d.long(d.next()).toInt()
            d.next() // keymaster/keymint version
            d.next() // keymint security level
            val challenge = d.bytes(d.next())
            d.next() // uniqueId
            val sw = d.next()
            val hw = d.next()

            var bootState: BootState? = null
            var locked: Boolean? = null
            var bootKey: ByteArray? = null
            var osVersion: Int? = null
            var osPatch: Int? = null
            // Read the software list first, then let the hardware list overwrite it.
            for (list in arrayOf(sw, hw)) {
                val items = d.inside(list)
                while (items.hasNext()) {
                    val item = items.next()
                    if (item.tagClass != Der.CONTEXT) continue
                    val value = items.inside(item).let { it to it.next() }
                    when (item.tag) {
                        TAG_ROOT_OF_TRUST -> {
                            val r = value.first.inside(value.second)
                            bootKey = r.bytes(r.next())
                            locked = r.bool(r.next())
                            bootState = when (r.long(r.next()).toInt()) {
                                0 -> BootState.VERIFIED
                                1 -> BootState.SELF_SIGNED
                                2 -> BootState.UNVERIFIED
                                else -> BootState.FAILED
                            }
                        }
                        TAG_OS_VERSION -> osVersion = value.first.long(value.second).toInt()
                        TAG_OS_PATCH -> osPatch = value.first.long(value.second).toInt()
                    }
                }
            }
            return KeyAttestation(version, secLevel, challenge, bootState, locked, bootKey, osVersion, osPatch)
        }

        /** True when the OS-reported patch (YYYY-MM-DD) differs from the hardware's YYYYMM. */
        fun patchMismatch(hardwareYyyyMm: Int?, osReported: String): Boolean {
            if (hardwareYyyyMm == null || hardwareYyyyMm == 0) return false
            val p = osReported.split('-')
            val y = p.getOrNull(0)?.toIntOrNull() ?: return false
            val m = p.getOrNull(1)?.toIntOrNull() ?: return false
            return y * 100 + m != hardwareYyyyMm
        }

        fun hex(b: ByteArray, max: Int = b.size): String {
            val sb = StringBuilder(max * 2)
            for (i in 0 until minOf(max, b.size)) sb.append("%02x".format(b[i]))
            return sb.toString()
        }
    }
}
