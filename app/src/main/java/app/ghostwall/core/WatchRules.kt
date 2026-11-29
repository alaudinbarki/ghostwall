package app.ghostwall.core

/**
 * Decisions for the background watch, kept free of Android so they are unit tested.
 * The Android side only collects numbers and calls these.
 */
object WatchRules {
    /** Bytes an app may upload in the background within one check before we alert. */
    const val UPLOAD_BURST = 25L * 1024 * 1024
    /** Background upload per app per day that is worth an alert even if it trickled out. */
    const val UPLOAD_DAILY = 100L * 1024 * 1024
    /** Battery drain with the screen mostly off that counts as "something is busy". %/hour. */
    const val DRAIN_PER_HOUR = 3.0
    /** Background service runtime (screen off) worth listing. */
    const val SERVICE_MIN_MS = 5L * 60 * 1000

    data class Upload(val uid: Int, val burst: Long, val today: Long, val daily: Boolean)

    /**
     * Compares cumulative background upload bytes since midnight per uid.
     * [prev] is the previous snapshot (empty after midnight). [alertedToday] holds uids that
     * already got a daily alert so they are not repeated.
     */
    fun uploads(prev: Map<Int, Long>, now: Map<Int, Long>, alertedToday: Set<Int>): List<Upload> {
        val out = ArrayList<Upload>()
        for ((uid, total) in now) {
            val before = prev[uid] ?: 0L
            val delta = if (total >= before) total - before else total // counters reset: take what we see
            val burst = delta >= UPLOAD_BURST
            val daily = total >= UPLOAD_DAILY && uid !in alertedToday
            if (burst || daily) out += Upload(uid, delta, total, daily)
        }
        out.sortByDescending { it.burst }
        return out
    }

    /**
     * Battery drain rate in %/hour when the screen was on for under 10% of the interval and the
     * phone was not charging. Null when the interval is too short or the screen was in use.
     */
    fun screenOffDrain(levelStart: Int, levelEnd: Int, intervalMs: Long, screenOnMs: Long, charging: Boolean): Double? {
        if (charging || intervalMs < 45 * 60 * 1000L || levelStart < 0 || levelEnd < 0) return null
        if (screenOnMs > intervalMs / 10) return null
        val dropped = levelStart - levelEnd
        if (dropped <= 0) return 0.0
        return dropped * 3_600_000.0 / intervalMs
    }

    /** One usage event: [start] true for a foreground-service start, false for its stop. */
    data class ServiceEvent(val pkg: String, val time: Long, val start: Boolean)

    /**
     * Total foreground-service time per package inside [from, to], counting a service that was
     * already running at [from] or still running at [to]. Only packages above [SERVICE_MIN_MS].
     */
    fun serviceTime(events: List<ServiceEvent>, from: Long, to: Long): Map<String, Long> {
        val open = HashMap<String, Long>()
        val total = HashMap<String, Long>()
        for (e in events.sortedBy { it.time }) {
            if (e.start) {
                if (e.pkg !in open) open[e.pkg] = e.time.coerceAtLeast(from)
            } else {
                val began = open.remove(e.pkg) ?: from // started before the window
                total[e.pkg] = (total[e.pkg] ?: 0) + (e.time.coerceAtMost(to) - began).coerceAtLeast(0)
            }
        }
        for ((pkg, began) in open) total[pkg] = (total[pkg] ?: 0) + (to - began).coerceAtLeast(0)
        return total.filterValues { it >= SERVICE_MIN_MS }
    }

    /**
     * Screen-on time inside [from, to] from interactive/non-interactive events
     * (true = screen turned on). [onAtStart] is the state at [from].
     */
    fun screenOnTime(events: List<Pair<Long, Boolean>>, from: Long, to: Long, onAtStart: Boolean): Long {
        var on = onAtStart
        var since = from
        var sum = 0L
        for ((t, nowOn) in events.sortedBy { it.first }) {
            if (t < from || t > to) continue
            if (on && !nowOn) sum += t - since
            if (!on && nowOn) since = t
            on = nowOn
        }
        if (on) sum += to - since
        return sum
    }

    /** Memory is under pressure when Android says so or less than 1.5x its kill line is free. */
    fun memoryPressure(availBytes: Long, thresholdBytes: Long, lowMemory: Boolean) =
        lowMemory || (thresholdBytes > 0 && availBytes < thresholdBytes * 3 / 2)
}
