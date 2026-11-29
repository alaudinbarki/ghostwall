package app.ghostwall.core

import java.util.Locale

/** Parses /proc/meminfo into kB values, e.g. "MemAvailable" -> 1834220. */
object MemInfo {
    fun parse(text: String): Map<String, Long> {
        val out = HashMap<String, Long>(64)
        for (line in text.lineSequence()) {
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val rest = line.substring(colon + 1).trim()
            val num = rest.takeWhile { it.isDigit() }
            if (num.isNotEmpty()) out[line.substring(0, colon)] = num.toLong()
        }
        return out
    }
}

/**
 * When to raise an unlock alarm. Entries are (epochMillis, success) pairs, oldest first.
 * Alarm on the 3rd failure in a row, then every 3rd after that, so a burst of guesses
 * produces a few alerts instead of one per attempt.
 */
object UnlockPolicy {
    const val ALERT_EVERY = 3

    fun failureStreak(entries: List<Pair<Long, Boolean>>): Int {
        var n = 0
        for (i in entries.indices.reversed()) { if (entries[i].second) break; n++ }
        return n
    }

    fun shouldAlert(entries: List<Pair<Long, Boolean>>): Boolean {
        val s = failureStreak(entries)
        return s > 0 && s % ALERT_EVERY == 0
    }

    fun failuresSince(entries: List<Pair<Long, Boolean>>, since: Long) =
        entries.count { !it.second && it.first >= since }
}

object Fmt {
    fun bytes(b: Long): String {
        if (b < 1024) return "$b B"
        val units = arrayOf("KB", "MB", "GB", "TB")
        var v = b / 1024.0
        var i = 0
        while (v >= 1024 && i < units.lastIndex) { v /= 1024; i++ }
        return if (v >= 100) String.format(Locale.US, "%.0f %s", v, units[i])
        else String.format(Locale.US, "%.1f %s", v, units[i])
    }

    fun rate(bytesPerSec: Long) = bytes(bytesPerSec) + "/s"

    fun duration(ms: Long): String {
        val m = ms / 60_000
        val d = m / 1440; val h = (m % 1440) / 60; val mm = m % 60
        return when {
            d > 0 -> "${d}d ${h}h"
            h > 0 -> "${h}h ${mm}m"
            else -> "${mm}m"
        }
    }

    /** Months between a YYYY-MM-DD patch date and today's (year, month). Null if unparseable. */
    fun monthsSince(patch: String, year: Int, month: Int): Int? {
        val p = patch.split('-')
        if (p.size < 2) return null
        val y = p[0].toIntOrNull() ?: return null
        val m = p[1].toIntOrNull() ?: return null
        return (year - y) * 12 + (month - m)
    }
}
