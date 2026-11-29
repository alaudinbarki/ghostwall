package app.ghostwall.core

import app.ghostwall.core.WatchRules.ServiceEvent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WatchRulesTest {
    private val MB = 1024L * 1024
    private val MIN = 60_000L
    private val HOUR = 60 * MIN

    @Test fun uploadBurstIsFlagged() {
        val r = WatchRules.uploads(mapOf(10100 to 5 * MB), mapOf(10100 to 40 * MB, 10200 to 6 * MB), emptySet())
        assertEquals(1, r.size)
        assertEquals(10100, r[0].uid)
        assertEquals(35 * MB, r[0].burst)
        assertFalse(r[0].daily)
    }

    @Test fun dailyTotalAlertsOnce() {
        val prev = mapOf(10100 to 95 * MB)
        val now = mapOf(10100 to 101 * MB)
        assertTrue(WatchRules.uploads(prev, now, emptySet()).single().daily)
        assertTrue(WatchRules.uploads(prev, now, setOf(10100)).isEmpty())
    }

    @Test fun counterResetDoesNotGoNegative() {
        val r = WatchRules.uploads(mapOf(10100 to 90 * MB), mapOf(10100 to 30 * MB), emptySet())
        assertEquals(30 * MB, r.single().burst)
    }

    @Test fun drainOnlyCountsWhenScreenMostlyOff() {
        assertEquals(4.0, WatchRules.screenOffDrain(80, 76, HOUR, 2 * MIN, false)!!, 0.001)
        assertNull(WatchRules.screenOffDrain(80, 70, HOUR, 20 * MIN, false))   // screen in use
        assertNull(WatchRules.screenOffDrain(80, 70, HOUR, 0, true))           // charging
        assertNull(WatchRules.screenOffDrain(80, 70, 20 * MIN, 0, false))      // too short
    }

    @Test fun serviceTimeHandlesOpenEnds() {
        val ev = listOf(
            ServiceEvent("a", 10 * MIN, true), ServiceEvent("a", 30 * MIN, false), // 20 min
            ServiceEvent("b", 5 * MIN, false),                                      // ran from window start
            ServiceEvent("c", 50 * MIN, true),                                      // still running at end
            ServiceEvent("d", 20 * MIN, true), ServiceEvent("d", 22 * MIN, false),  // 2 min: dropped
        )
        val t = WatchRules.serviceTime(ev, 0, 60 * MIN)
        assertEquals(20 * MIN, t["a"])
        assertEquals(5 * MIN, t["b"])
        assertEquals(10 * MIN, t["c"])
        assertFalse("d" in t)
    }

    @Test fun screenOnTime() {
        val ev = listOf(10 * MIN to true, 25 * MIN to false, 50 * MIN to true)
        assertEquals(25 * MIN, WatchRules.screenOnTime(ev, 0, 60 * MIN, false))
        assertEquals(60 * MIN, WatchRules.screenOnTime(emptyList(), 0, 60 * MIN, true))
    }

    @Test fun memoryPressure() {
        assertTrue(WatchRules.memoryPressure(300 * MB, 216 * MB, false))
        assertFalse(WatchRules.memoryPressure(900 * MB, 216 * MB, false))
        assertTrue(WatchRules.memoryPressure(900 * MB, 216 * MB, true))
    }
}
