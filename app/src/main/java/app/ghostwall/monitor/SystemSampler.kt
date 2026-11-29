package app.ghostwall.monitor

import android.app.ActivityManager
import android.app.AppOpsManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.TrafficStats
import android.os.BatteryManager
import android.os.Build
import android.os.Debug
import android.os.Environment
import android.os.PowerManager
import android.os.Process
import android.os.StatFs
import android.os.SystemClock
import app.ghostwall.core.MemInfo
import java.io.File
import java.util.Calendar

class Sample(
    val memTotal: Long, val memAvail: Long, val lowMemory: Boolean, val lowThreshold: Long,
    val cached: Long, val swapTotal: Long, val swapFree: Long,
    val storageTotal: Long, val storageFree: Long,
    val batteryPct: Int, val batteryTempC: Float, val charging: Boolean,
    val rxRate: Long, val txRate: Long,
    val uptimeMs: Long, val cores: Int, val cpuMhzAvg: Int?, val cpuMhzMax: Int?,
    val thermal: Int?, val ownPssKb: Long,
)

class AppUse(val pkg: String, val label: String, val value: Long)

/**
 * Reads system numbers on demand. The Monitor tab calls [sample] once a second only while it
 * is on screen; nothing samples in the background, so the monitor costs nothing when closed.
 */
class SystemSampler(private val ctx: Context) {
    private val am = ctx.getSystemService(ActivityManager::class.java)
    private val memInfo = ActivityManager.MemoryInfo()
    private val cores = Runtime.getRuntime().availableProcessors()
    private val freqFiles = Array(cores) { File("/sys/devices/system/cpu/cpu$it/cpufreq/scaling_cur_freq") }
    private var lastRx = -1L
    private var lastTx = -1L
    private var lastAt = 0L
    private var tick = 0
    private var ownPss = 0L
    private var battery = Triple(0, 0f, false)
    private var storage = 0L to 0L

    fun sample(): Sample {
        am.getMemoryInfo(memInfo)
        val proc = runCatching { MemInfo.parse(File("/proc/meminfo").readText()) }.getOrDefault(emptyMap())

        val now = SystemClock.elapsedRealtime()
        val rx = TrafficStats.getTotalRxBytes()
        val tx = TrafficStats.getTotalTxBytes()
        var rxRate = 0L; var txRate = 0L
        if (lastRx >= 0 && now > lastAt && rx >= 0 && tx >= 0) {
            rxRate = (rx - lastRx) * 1000 / (now - lastAt)
            txRate = (tx - lastTx) * 1000 / (now - lastAt)
        }
        lastRx = rx; lastTx = tx; lastAt = now

        // Slower-moving numbers refresh every 5th tick to keep each sample cheap.
        val t = tick++
        // Own PSS walks the kernel's memory maps: the costliest read here, so every 30 s only.
        if (t % 15 == 0) ownPss = Debug.getPss() // every 30 s at one sample per 2 s
        if (t % 3 == 0) { // battery and storage: every 6 s
            battery = readBattery()
            val st = StatFs(Environment.getDataDirectory().path)
            storage = st.totalBytes to st.availableBytes
        }

        val freqs = freqFiles.mapNotNull { f -> runCatching { f.readText().trim().toInt() / 1000 }.getOrNull()?.takeIf { it > 0 } }
        val thermal = if (Build.VERSION.SDK_INT >= 29) ctx.getSystemService(PowerManager::class.java).currentThermalStatus else null

        return Sample(
            memTotal = memInfo.totalMem, memAvail = memInfo.availMem,
            lowMemory = memInfo.lowMemory, lowThreshold = memInfo.threshold,
            cached = (proc["Cached"] ?: 0) * 1024,
            swapTotal = (proc["SwapTotal"] ?: 0) * 1024, swapFree = (proc["SwapFree"] ?: 0) * 1024,
            storageTotal = storage.first, storageFree = storage.second,
            batteryPct = battery.first, batteryTempC = battery.second, charging = battery.third,
            rxRate = rxRate.coerceAtLeast(0), txRate = txRate.coerceAtLeast(0),
            uptimeMs = now, cores = cores,
            cpuMhzAvg = if (freqs.isEmpty()) null else freqs.average().toInt(),
            cpuMhzMax = freqs.maxOrNull(),
            thermal = thermal, ownPssKb = ownPss,
        )
    }

    private fun readBattery(): Triple<Int, Float, Boolean> {
        val i: Intent = ctx.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED)) ?: return battery
        val level = i.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
        val scale = i.getIntExtra(BatteryManager.EXTRA_SCALE, 100)
        val temp = i.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0) / 10f
        val status = i.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
        val charging = status == BatteryManager.BATTERY_STATUS_CHARGING || status == BatteryManager.BATTERY_STATUS_FULL
        return Triple(if (level >= 0 && scale > 0) level * 100 / scale else -1, temp, charging)
    }

    // --- Usage access (optional, granted by the user in system settings) ---

    @Suppress("DEPRECATION")
    fun hasUsageAccess(): Boolean {
        val ops = ctx.getSystemService(AppOpsManager::class.java)
        val mode = if (Build.VERSION.SDK_INT >= 29)
            ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName)
        else ops.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName)
        return mode == AppOpsManager.MODE_ALLOWED
    }

    private fun startOfDay() = Calendar.getInstance().apply {
        set(Calendar.HOUR_OF_DAY, 0); set(Calendar.MINUTE, 0); set(Calendar.SECOND, 0); set(Calendar.MILLISECOND, 0)
    }.timeInMillis

    private fun label(pkg: String) = runCatching {
        ctx.packageManager.getApplicationLabel(ctx.packageManager.getApplicationInfo(pkg, 0)).toString()
    }.getOrDefault(pkg)

    /** Last time each app was in the foreground, over the past 90 days. */
    fun lastUsed(): Map<String, Long> {
        val usm = ctx.getSystemService(UsageStatsManager::class.java)
        val now = System.currentTimeMillis()
        return usm.queryAndAggregateUsageStats(now - 90L * 24 * 3_600_000, now).mapValues { it.value.lastTimeUsed }
    }

    /** Screen time per app since midnight, biggest first. */
    fun screenTimeToday(limit: Int = 6): List<AppUse> {
        val usm = ctx.getSystemService(UsageStatsManager::class.java)
        val stats = usm.queryAndAggregateUsageStats(startOfDay(), System.currentTimeMillis())
        return stats.values.filter { it.totalTimeInForeground > 60_000 && it.packageName != ctx.packageName }
            .sortedByDescending { it.totalTimeInForeground }.take(limit)
            .map { AppUse(it.packageName, label(it.packageName), it.totalTimeInForeground) }
    }

    /** Bytes sent + received per app since midnight on Wi-Fi and mobile. Shows apps that phone home. */
    @Suppress("DEPRECATION")
    fun dataToday(limit: Int = 6): List<AppUse> {
        val nsm = ctx.getSystemService(NetworkStatsManager::class.java)
        val byUid = HashMap<Int, Long>()
        val b = NetworkStats.Bucket()
        for (type in intArrayOf(ConnectivityManager.TYPE_WIFI, ConnectivityManager.TYPE_MOBILE)) {
            runCatching {
                val (start, end) = app.ghostwall.watch.BackgroundWatch.statsWindow()
                val s = nsm.querySummary(type, null, start, end)
                try {
                    while (s.hasNextBucket()) {
                        s.getNextBucket(b)
                        byUid[b.uid] = (byUid[b.uid] ?: 0) + b.rxBytes + b.txBytes
                    }
                } finally { s.close() }
            }
        }
        val pm = ctx.packageManager
        return byUid.entries.filter { it.key >= Process.FIRST_APPLICATION_UID && it.value > 0 }
            .sortedByDescending { it.value }.take(limit)
            .mapNotNull { (uid, bytes) ->
                val pkg = pm.getPackagesForUid(uid)?.firstOrNull() ?: return@mapNotNull null
                AppUse(pkg, label(pkg), bytes)
            }
    }
}
