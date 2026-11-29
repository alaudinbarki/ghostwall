package app.ghostwall.core

/**
 * Which app looked up which domain, in memory only. Bounded so it can never grow: at most
 * [MAX_APPS] apps (least recently active dropped first) and [RECENT] names per app.
 * Never written to disk; cleared when the Shield stops.
 */
class AppActivity {
    class Entry(val uid: Int) {
        @Volatile var lookups = 0; private set
        @Volatile var blocked = 0; private set
        @Volatile var lastAt = 0L; private set
        private val recent = arrayOfNulls<String>(RECENT)
        private val recentBlocked = BooleanArray(RECENT)
        private var head = 0
        private var count = 0

        @Synchronized
        fun record(name: String, wasBlocked: Boolean, now: Long) {
            lookups++
            if (wasBlocked) blocked++
            lastAt = now
            // Skip repeats of the most recent name: apps look the same host up many times.
            val last = (head - 1 + RECENT) % RECENT
            if (count > 0 && recent[last] == name) { recentBlocked[last] = wasBlocked; return }
            recent[head] = name
            recentBlocked[head] = wasBlocked
            head = (head + 1) % RECENT
            if (count < RECENT) count++
        }

        /** Newest first: (domain, blocked). */
        @Synchronized
        fun recent(): List<Pair<String, Boolean>> {
            val out = ArrayList<Pair<String, Boolean>>(count)
            for (i in 1..count) {
                val idx = (head - i + RECENT) % RECENT
                out += recent[idx]!! to recentBlocked[idx]
            }
            return out
        }
    }

    private val map = object : LinkedHashMap<Int, Entry>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Int, Entry>?) = size > MAX_APPS
    }

    fun record(uid: Int, name: String, blocked: Boolean, now: Long) {
        val e = synchronized(map) { map.getOrPut(uid) { Entry(uid) } }
        e.record(name, blocked, now)
    }

    /** Most lookups first. */
    fun snapshot(): List<Entry> = synchronized(map) { map.values.toList() }.sortedByDescending { it.lookups }

    fun get(uid: Int): Entry? = synchronized(map) { map[uid] }

    fun clear() = synchronized(map) { map.clear() }

    companion object {
        const val MAX_APPS = 256
        const val RECENT = 12
    }
}
