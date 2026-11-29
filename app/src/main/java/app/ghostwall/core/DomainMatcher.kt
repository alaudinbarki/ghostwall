package app.ghostwall.core

import java.io.BufferedReader

/**
 * Decides whether a DNS name is blocked.
 *
 * - [exact] holds hosts-file entries (StevenBlack and similar). Those lists name each
 *   host on purpose, so only the exact name matches, the same way Pi-hole treats them.
 * - [wildcard] holds Ghostwall's own curated list, where `doubleclick.net` also covers
 *   `ad.doubleclick.net`.
 * - [allowed] is the user's allowlist; it wins over both and also covers subdomains.
 */
class DomainMatcher(
    val exact: HashIndex,
    val wildcard: HashIndex,
    private val allowed: Set<String> = emptySet(),
) {
    private val allowedHashes: HashIndex = run {
        val l = LongList(allowed.size.coerceAtLeast(1))
        allowed.forEach { l.add(HashIndex.fnv(it)) }
        l.toIndex()
    }

    val size: Int get() = exact.size + wildcard.size

    fun isBlocked(name: String): Boolean {
        val end = if (name.endsWith('.')) name.length - 1 else name.length
        if (end <= 0) return false
        if (anySuffixIn(allowedHashes, name, end)) return false
        if (HashIndex.fnv(name, 0, end) in exact) return true
        return anySuffixIn(wildcard, name, end)
    }

    /** Checks `a.b.c`, then `b.c`, then `c`, without allocating substrings. */
    private fun anySuffixIn(index: HashIndex, name: String, end: Int): Boolean {
        if (index.size == 0) return false
        var start = 0
        while (start < end) {
            if (HashIndex.fnv(name, start, end) in index) return true
            val dot = name.indexOf('.', start)
            if (dot < 0 || dot >= end) return false
            start = dot + 1
        }
        return false
    }

    companion object {
        val EMPTY = DomainMatcher(HashIndex.EMPTY, HashIndex.EMPTY)
    }
}

/**
 * Reads hosts files (`0.0.0.0 ads.example.com`), plain domain lists (`ads.example.com`)
 * and the domain-only subset of Adblock syntax (`||ads.example.com^`).
 * Everything else (comments, cosmetic rules, IP-only lines) is skipped.
 */
object HostsParser {
    private val IGNORED = setOf(
        "localhost", "localhost.localdomain", "local", "broadcasthost",
        "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
        "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "0.0.0.0",
    )

    fun parse(reader: BufferedReader): HashIndex {
        val out = LongList(64 * 1024)
        reader.forEachLine { line -> parseLine(line) { out.add(HashIndex.fnv(it)) } }
        return out.toIndex()
    }

    /** Calls [emit] with each lowercase domain found on [raw]. Visible for tests. */
    inline fun parseLine(raw: String, emit: (String) -> Unit) {
        // '#' starts a comment only at line start or after whitespace. In "site.com##.ad"
        // (an Adblock cosmetic rule) it does not, and treating it as one would block site.com.
        var hash = -1
        for (i in raw.indices) if (raw[i] == '#' && (i == 0 || raw[i - 1].isWhitespace())) { hash = i; break }
        val line = (if (hash >= 0) raw.substring(0, hash) else raw).trim()
        if (line.contains('#')) return
        if (line.isEmpty() || line.startsWith('!') || line.startsWith('[')) return
        if (line.startsWith("||")) {
            val caret = line.indexOf('^')
            if (caret > 2 && (caret == line.length - 1)) {
                val d = line.substring(2, caret).lowercase()
                if (isDomain(d)) emit(d)
            }
            return
        }
        val parts = line.split(' ', '\t').filter { it.isNotEmpty() }
        val names = if (parts.size > 1 && looksLikeIp(parts[0])) parts.drop(1) else parts.take(1)
        for (n in names) {
            val d = n.lowercase().trimEnd('.')
            if (isDomain(d)) emit(d)
        }
    }

    fun looksLikeIp(s: String): Boolean =
        s.contains(':') || (s.isNotEmpty() && s.all { it.isDigit() || it == '.' })

    fun isDomain(d: String): Boolean {
        if (d.length !in 3..253 || d in IGNORED || !d.contains('.')) return false
        if (d.startsWith('.') || d.startsWith('-') || d.contains("..")) return false
        if (looksLikeIp(d)) return false
        return d.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '.' || it == '_' }
    }
}
