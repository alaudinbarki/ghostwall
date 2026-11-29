package app.ghostwall.core

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * A read-only set of 64-bit hashes kept as one sorted LongArray.
 *
 * Why not HashSet<String>: 100k domains as Strings cost ~10 MB of heap and a slow load.
 * As sorted longs they cost 8 bytes each (~800 KB), load from disk in a single read,
 * and look up with a binary search that allocates nothing.
 *
 * Collision odds with FNV-1a 64 at 1e6 entries are ~1e-8 per lookup, which is fine for a
 * blocklist. Malware hashes use the first 8 bytes of SHA-256, which is uniformly distributed.
 */
class HashIndex private constructor(private val sorted: LongArray) {

    val size: Int get() = sorted.size

    operator fun contains(hash: Long): Boolean = sorted.binarySearch(hash) >= 0

    fun writeTo(file: File) {
        val buf = ByteBuffer.allocate(HEADER + sorted.size * 8).order(ByteOrder.BIG_ENDIAN)
        buf.putInt(MAGIC).putInt(VERSION).putInt(sorted.size)
        for (h in sorted) buf.putLong(h)
        val tmp = File(file.path + ".tmp")
        tmp.writeBytes(buf.array())
        if (!tmp.renameTo(file)) {
            tmp.delete()
            error("Could not save ${file.name}")
        }
    }

    companion object {
        private const val MAGIC = 0x4757424C // "GWBL"
        private const val VERSION = 1
        private const val HEADER = 12

        val EMPTY = HashIndex(LongArray(0))

        /** Sorts and de-duplicates. The input array is consumed (sorted in place). */
        fun of(hashes: LongArray, count: Int = hashes.size): HashIndex {
            if (count == 0) return EMPTY
            hashes.sort(0, count)
            var w = 1
            for (r in 1 until count) if (hashes[r] != hashes[w - 1]) hashes[w++] = hashes[r]
            return HashIndex(hashes.copyOf(w))
        }

        /** One sorted, de-duplicated index from several (each list loaded separately). */
        fun merge(parts: List<HashIndex>): HashIndex {
            val nonEmpty = parts.filter { it.size > 0 }
            if (nonEmpty.isEmpty()) return EMPTY
            if (nonEmpty.size == 1) return nonEmpty[0]
            val all = LongArray(nonEmpty.sumOf { it.size })
            var p = 0
            for (x in nonEmpty) { System.arraycopy(x.sorted, 0, all, p, x.size); p += x.size }
            return of(all)
        }

        /** Returns null when the file is missing or not a Ghostwall index. */
        fun readFrom(file: File): HashIndex? {
            if (!file.isFile) return null
            val bytes = file.readBytes()
            if (bytes.size < HEADER) return null
            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
            if (buf.int != MAGIC || buf.int != VERSION) return null
            val n = buf.int
            if (n < 0 || bytes.size != HEADER + n * 8) return null
            val arr = LongArray(n)
            buf.asLongBuffer().get(arr)
            return HashIndex(arr)
        }

        private const val FNV_OFFSET = -0x340d631b7bdddcdbL // 0xcbf29ce484222325
        private const val FNV_PRIME = 0x100000001b3L

        /**
         * FNV-1a over chars [start, end) of [s], ASCII-lowercased on the fly so callers
         * can hash a suffix of a domain without allocating a substring.
         */
        fun fnv(s: CharSequence, start: Int = 0, end: Int = s.length): Long {
            var h = FNV_OFFSET
            for (i in start until end) {
                var c = s[i].code
                if (c in 'A'.code..'Z'.code) c += 32
                h = (h xor c.toLong()) * FNV_PRIME
            }
            return h
        }

        /** First 8 bytes of a 64-char SHA-256 hex string, or null if it is not one. */
        fun sha256Prefix(hex: CharSequence): Long? {
            if (hex.length != 64) return null
            var v = 0L
            for (i in 0 until 64) {
                val d = Character.digit(hex[i], 16)
                if (d < 0) return null
                if (i < 16) v = (v shl 4) or d.toLong()
            }
            return v
        }

        fun sha256Prefix(digest: ByteArray): Long {
            require(digest.size >= 8)
            return ByteBuffer.wrap(digest, 0, 8).order(ByteOrder.BIG_ENDIAN).long
        }
    }
}

/** Growable LongArray without boxing. */
class LongList(initial: Int = 1024) {
    var data = LongArray(initial); private set
    var size = 0; private set

    fun add(v: Long) {
        if (size == data.size) data = data.copyOf(data.size * 2)
        data[size++] = v
    }

    fun toIndex(): HashIndex = HashIndex.of(data, size)
}
