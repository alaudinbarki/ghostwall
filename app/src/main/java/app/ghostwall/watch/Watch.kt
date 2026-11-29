package app.ghostwall.watch

import android.app.ActivityManager
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.camera2.CameraManager
import android.media.AudioManager
import android.media.AudioRecordingConfiguration
import android.net.ConnectivityManager
import android.os.BatteryManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.Process
import app.ghostwall.Bg
import app.ghostwall.MainActivity
import app.ghostwall.Notifier
import app.ghostwall.R
import app.ghostwall.core.Fmt
import app.ghostwall.core.WatchRules
import app.ghostwall.monitor.SystemSampler
import java.io.File
import java.util.Calendar

enum class Kind { UPLOAD, SERVICE, DRAIN, MEMORY, CAMERA, MIC, CHECK }

class WatchEvent(val time: Long, val kind: Kind, val pkg: String?, val title: String, val detail: String)

/** Last 300 watch events in app-private, no-backup storage. Tab-separated, one per line. */
object EventLog {
    private const val KEEP = 300
    private fun file(ctx: Context) = File(ctx.noBackupFilesDir, "watch.log")

    @Synchronized
    fun read(ctx: Context): List<WatchEvent> {
        val f = file(ctx)
        if (!f.isFile) return emptyList()
        return f.readLines().mapNotNull { l ->
            val p = l.split('\t')
            if (p.size < 5) return@mapNotNull null
            val kind = runCatching { Kind.valueOf(p[1]) }.getOrNull() ?: return@mapNotNull null
            WatchEvent(p[0].toLongOrNull() ?: return@mapNotNull null, kind, p[2].ifEmpty { null }, p[3], p[4])
        }
    }

    @Synchronized
    fun add(ctx: Context, kind: Kind, pkg: String?, title: String, detail: String) {
        val clean = { s: String -> s.replace('\t', ' ').replace('\n', ' ') }
        val line = "${System.currentTimeMillis()}\t$kind\t${pkg ?: ""}\t${clean(title)}\t${clean(detail)}"
        val lines = (file(ctx).takeIf { it.isFile }?.readLines().orEmpty() + line).takeLast(KEEP)
        file(ctx).writeText(lines.joinToString("\n"))
    }

    @Synchronized
    fun clear(ctx: Context) { file(ctx).delete() }

    fun alertsSince(ctx: Context, since: Long) = read(ctx).count { it.time >= since && it.kind != Kind.CHECK }
}

/** Small persistent state for comparing one check with the next. */
private class WatchState(ctx: Context) {
    private val p = ctx.getSharedPreferences("watch", Context.MODE_PRIVATE)
    var enabled: Boolean get() = p.getBoolean("on", false); set(v) = p.edit().putBoolean("on", v).apply()
    var lastCheck: Long get() = p.getLong("last", 0); set(v) = p.edit().putLong("last", v).apply()
    var lastBattery: Int get() = p.getInt("bat", -1); set(v) = p.edit().putInt("bat", v).apply()
    var batteryAt: Long get() = p.getLong("batAt", 0); set(v) = p.edit().putLong("batAt", v).apply()
    var batteryInteractive: Boolean get() = p.getBoolean("batInter", true); set(v) = p.edit().putBoolean("batInter", v).apply()
    var lastInteractive: Boolean get() = p.getBoolean("inter", true); set(v) = p.edit().putBoolean("inter", v).apply()
    var day: Int get() = p.getInt("day", -1); set(v) = p.edit().putInt("day", v).apply()
    var lastDrainAlert: Long get() = p.getLong("drainAt", 0); set(v) = p.edit().putLong("drainAt", v).apply()
    var lastMemAlert: Long get() = p.getLong("memAt", 0); set(v) = p.edit().putLong("memAt", v).apply()

    var uploads: Map<Int, Long>
        get() = p.getString("up", "")!!.split(',').mapNotNull {
            val (u, b) = it.split(':').takeIf { x -> x.size == 2 } ?: return@mapNotNull null
            (u.toIntOrNull() ?: return@mapNotNull null) to (b.toLongOrNull() ?: return@mapNotNull null)
        }.toMap()
        set(v) = p.edit().putString("up", v.entries.joinToString(",") { "${it.key}:${it.value}" }).apply()

    var alerted: Set<Int>
        get() = p.getStringSet("alerted", emptySet())!!.mapNotNull { it.toIntOrNull() }.toSet()
        set(v) = p.edit().putStringSet("alerted", v.map { it.toString() }.toSet()).apply()

    var ignored: Set<String>
        get() = p.getStringSet("ignored", emptySet())!!.toSet()
        set(v) = p.edit().putStringSet("ignored", v).apply()
}

/**
 * The periodic background check. Runs every 15 minutes as a system job (Android batches it with
 * other work, so it costs almost no battery) and survives reboots. Needs Usage access.
 */
object BackgroundWatch {
    private const val JOB_ID = 4242
    const val PERIOD_MS = 15 * 60 * 1000L

    fun isEnabled(ctx: Context) = WatchState(ctx).enabled
    fun lastCheck(ctx: Context) = WatchState(ctx).lastCheck
    fun ignored(ctx: Context) = WatchState(ctx).ignored
    fun ignore(ctx: Context, pkg: String) { val s = WatchState(ctx); s.ignored = s.ignored + pkg }
    fun unignore(ctx: Context, pkg: String) { val s = WatchState(ctx); s.ignored = s.ignored - pkg }

    fun enable(ctx: Context, on: Boolean) {
        WatchState(ctx).enabled = on
        if (needed(ctx)) schedule(ctx) else ctx.getSystemService(JobScheduler::class.java).cancel(JOB_ID)
    }

    /** Idempotent: safe to call on every app open. */
    /** The job runs if the background watch or hardened-mode auto-reboot needs it. */
    private fun needed(ctx: Context) = WatchState(ctx).enabled || app.ghostwall.guard.HardenedMode.rebootHours(ctx) > 0

    fun schedule(ctx: Context) {
        if (!needed(ctx)) return
        val js = ctx.getSystemService(JobScheduler::class.java)
        if (js.getPendingJob(JOB_ID) != null) return
        js.schedule(JobInfo.Builder(JOB_ID, ComponentName(ctx, WatchJob::class.java))
            .setPeriodic(PERIOD_MS)
            .setPersisted(true)
            .build())
    }

    private fun label(ctx: Context, pkg: String) = runCatching {
        ctx.packageManager.getApplicationLabel(ctx.packageManager.getApplicationInfo(pkg, 0)).toString()
    }.getOrDefault(pkg)

    private fun startOfDay() = Calendar.getInstance().apply {
        set(Calendar.HOUR_OF_DAY, 0); set(Calendar.MINUTE, 0); set(Calendar.SECOND, 0); set(Calendar.MILLISECOND, 0)
    }.timeInMillis

    /**
     * Android keeps network stats in 2-hour blocks and pro-rates any block a query only partly
     * covers. Querying "midnight to now" therefore under-counts a fresh upload (only the elapsed
     * share of the current block is counted). Align the start to a block boundary at or before
     * midnight, and end past the current block, so every byte counts in full.
     */
    fun statsWindow(): Pair<Long, Long> {
        val block = 2 * 3_600_000L
        val start = startOfDay() / block * block
        return start to (System.currentTimeMillis() / block + 1) * block
    }

    /** Bytes each app uploaded today (from the 2-hour block holding midnight) while in the background. */
    @Suppress("DEPRECATION")
    fun backgroundUploadsToday(ctx: Context): Map<Int, Long> {
        val nsm = ctx.getSystemService(NetworkStatsManager::class.java)
        val out = HashMap<Int, Long>()
        val b = NetworkStats.Bucket()
        for (type in intArrayOf(ConnectivityManager.TYPE_WIFI, ConnectivityManager.TYPE_MOBILE)) {
            runCatching {
                val (start, end) = statsWindow()
                val s = nsm.querySummary(type, null, start, end)
                try {
                    while (s.hasNextBucket()) {
                        s.getNextBucket(b)
                        if (b.uid < Process.FIRST_APPLICATION_UID || b.uid == Process.myUid()) continue
                        if (b.state == NetworkStats.Bucket.STATE_FOREGROUND) continue
                        out[b.uid] = (out[b.uid] ?: 0) + b.txBytes
                    }
                } finally { s.close() }
            }
        }
        return out
    }

    fun pkgOf(ctx: Context, uid: Int): String? = ctx.packageManager.getPackagesForUid(uid)?.firstOrNull()

    /** Runs every detector once. Returns how many new events it recorded. */
    fun check(ctx: Context): Int {
        if (!SystemSampler(ctx).hasUsageAccess()) return 0
        val st = WatchState(ctx)
        val now = System.currentTimeMillis()
        val from = st.lastCheck.takeIf { it > 0 && now - it < 6 * 3_600_000L } ?: (now - PERIOD_MS)
        val ignored = st.ignored
        val batteryFrom = st.batteryAt.takeIf { it > 0 && now - it < 6 * 3_600_000L } ?: from
        var found = 0

        // 1. Background uploads
        val today = Calendar.getInstance().get(Calendar.DAY_OF_YEAR)
        val ups = backgroundUploadsToday(ctx)
        val newDay = st.day != today
        if (newDay) { st.day = today; st.alerted = emptySet() }
        val alerted = st.alerted.toMutableSet()
        // A new day starts a new counting window: take a fresh baseline instead of re-reporting
        // traffic from before midnight as a burst.
        for (u in if (newDay) emptyList() else WatchRules.uploads(st.uploads, ups, alerted)) {
            val pkg = pkgOf(ctx, u.uid) ?: continue
            if (u.daily) alerted += u.uid
            if (pkg in ignored) continue
            val name = label(ctx, pkg)
            val title = ctx.getString(R.string.watch_upload_title, name, Fmt.bytes(if (u.burst >= WatchRules.UPLOAD_BURST) u.burst else u.today))
            val detail = ctx.getString(R.string.watch_upload_detail, Fmt.bytes(u.today))
            EventLog.add(ctx, Kind.UPLOAD, pkg, title, detail)
            Notifier.alert(ctx, 3000 + (pkg.hashCode() and 0xFFF), title, detail, MainActivity.TAB_MONITOR)
            found++
        }
        st.uploads = ups
        st.alerted = alerted

        // 2. Background services and screen time, from usage events (Android 10+ for service events)
        val usm = ctx.getSystemService(UsageStatsManager::class.java)
        val services = ArrayList<WatchRules.ServiceEvent>()
        val screen = ArrayList<Pair<Long, Boolean>>()
        val usedToday = HashSet<String>()
        runCatching {
            val events = usm.queryEvents(minOf(from, batteryFrom, startOfDay()), now)
            val e = UsageEvents.Event()
            while (events.hasNextEvent()) {
                events.getNextEvent(e)
                when (e.eventType) {
                    UsageEvents.Event.MOVE_TO_FOREGROUND -> usedToday += e.packageName
                    19 -> if (e.timeStamp >= from) services += WatchRules.ServiceEvent(e.packageName, e.timeStamp, true)  // FOREGROUND_SERVICE_START
                    20 -> if (e.timeStamp >= from) services += WatchRules.ServiceEvent(e.packageName, e.timeStamp, false) // FOREGROUND_SERVICE_STOP
                    15 -> screen += e.timeStamp to true   // SCREEN_INTERACTIVE
                    16 -> screen += e.timeStamp to false  // SCREEN_NON_INTERACTIVE
                }
            }
        }
        val screenOn = if (Build.VERSION.SDK_INT >= 28) WatchRules.screenOnTime(screen, from, now, st.lastInteractive) else now - from
        val window = now - from
        val running = WatchRules.serviceTime(services, from, now).filterKeys { it != ctx.packageName && it !in ignored }
        if (running.isNotEmpty() && screenOn < window / 2) {
            val list = running.entries.sortedByDescending { it.value }.take(5)
            val unknown = list.filter { it.key !in usedToday && it.value >= 30 * 60_000L }
            val text = list.joinToString(", ") { "${label(ctx, it.key)} ${Fmt.duration(it.value)}" }
            EventLog.add(ctx, Kind.SERVICE, list.first().key, ctx.getString(R.string.watch_busy_title), text)
            found++
            for ((pkg, ms) in unknown) {
                Notifier.alert(ctx, 3500 + (pkg.hashCode() and 0xFFF), ctx.getString(R.string.watch_service_ran, label(ctx, pkg), Fmt.duration(ms)),
                    ctx.getString(R.string.watch_service_ran_text), MainActivity.TAB_MONITOR)
            }
        }

        // 3. Battery drain with the screen off
        val battery = ctx.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = battery?.let {
            val l = it.getIntExtra(BatteryManager.EXTRA_LEVEL, -1); val s = it.getIntExtra(BatteryManager.EXTRA_SCALE, 100)
            if (l >= 0 && s > 0) l * 100 / s else -1
        } ?: -1
        val status = battery?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val charging = status == BatteryManager.BATTERY_STATUS_CHARGING || status == BatteryManager.BATTERY_STATUS_FULL
        val batteryScreenOn = if (Build.VERSION.SDK_INT >= 28)
            WatchRules.screenOnTime(screen, batteryFrom, now, st.batteryInteractive) else now - batteryFrom
        val rate = if (st.batteryAt == 0L) null
            else WatchRules.screenOffDrain(st.lastBattery, level, now - batteryFrom, batteryScreenOn, charging)
        if (rate != null && rate >= WatchRules.DRAIN_PER_HOUR && now - st.lastDrainAlert > 3 * 3_600_000L) {
            val who = running.keys.take(3).joinToString(", ") { label(ctx, it) }.ifEmpty { ctx.getString(R.string.watch_no_service) }
            val title = ctx.getString(R.string.watch_drain_title, "%.1f".format(rate))
            val detail = ctx.getString(R.string.watch_drain_detail, who)
            EventLog.add(ctx, Kind.DRAIN, null, title, detail)
            Notifier.alert(ctx, 3900, title, detail, MainActivity.TAB_MONITOR)
            st.lastDrainAlert = now
            found++
        }
        val interactive = ctx.getSystemService(PowerManager::class.java).isInteractive
        // The battery baseline moves only after a measured interval (or while charging), so
        // checks run closer together than 45 minutes still add up to one meaningful rate.
        if (st.batteryAt == 0L || rate != null || charging || now - batteryFrom >= 3 * 3_600_000L) {
            st.lastBattery = level; st.batteryAt = now; st.batteryInteractive = interactive
        }

        // 4. Memory pressure
        found += memoryCheck(ctx, running.keys)

        // 5. Keep the blocklists the user turned on fresh (weekly, Wi-Fi only).
        if (app.ghostwall.shield.Blocklist.refreshStale(ctx) > 0) app.ghostwall.shield.ShieldVpnService.reload(ctx)

        st.lastInteractive = interactive
        st.lastCheck = now
        return found
    }

    /** Records memory pressure at most once per 30 minutes; notifies only when the screen is off. */
    fun memoryCheck(ctx: Context, background: Collection<String>): Int {
        val st = WatchState(ctx)
        val now = System.currentTimeMillis()
        if (now - st.lastMemAlert < 30 * 60_000L) return 0
        val mi = ActivityManager.MemoryInfo()
        ctx.getSystemService(ActivityManager::class.java).getMemoryInfo(mi)
        if (!WatchRules.memoryPressure(mi.availMem, mi.threshold, mi.lowMemory)) return 0
        st.lastMemAlert = now
        val who = background.take(4).joinToString(", ") { label(ctx, it) }
        val title = ctx.getString(R.string.watch_mem_title, Fmt.bytes(mi.availMem))
        val detail = (if (who.isEmpty()) ctx.getString(R.string.watch_mem_none)
            else ctx.getString(R.string.watch_mem_running, who)) +
            ctx.getString(R.string.watch_mem_hint)
        EventLog.add(ctx, Kind.MEMORY, background.firstOrNull(), title, detail)
        if (!ctx.getSystemService(PowerManager::class.java).isInteractive)
            Notifier.alert(ctx, 3901, title, detail, MainActivity.TAB_MONITOR)
        return 1
    }

    /** Apps holding a foreground service right now (started in the last hour and not stopped). */
    fun servicesNow(ctx: Context): Set<String> {
        if (Build.VERSION.SDK_INT < 29) return emptySet()
        val now = System.currentTimeMillis()
        val ev = ArrayList<WatchRules.ServiceEvent>()
        runCatching {
            val events = ctx.getSystemService(UsageStatsManager::class.java).queryEvents(now - 3_600_000L, now)
            val e = UsageEvents.Event()
            while (events.hasNextEvent()) {
                events.getNextEvent(e)
                if (e.eventType == 19) ev += WatchRules.ServiceEvent(e.packageName, e.timeStamp, true)
                if (e.eventType == 20) ev += WatchRules.ServiceEvent(e.packageName, e.timeStamp, false)
            }
        }
        val open = LinkedHashSet<String>()
        for (x in ev.sortedBy { it.time }) if (x.start) open += x.pkg else open -= x.pkg
        open -= ctx.packageName
        return open
    }
}

class WatchJob : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        Bg.fire {
            if (runCatching { app.ghostwall.guard.HardenedMode.maybeReboot(this) }.getOrDefault(false)) return@fire
            if (BackgroundWatch.isEnabled(this)) runCatching { BackgroundWatch.check(this) }
            jobFinished(params, false)
        }
        return true
    }

    override fun onStopJob(params: JobParameters) = true
}

/**
 * Live alerts that need a running process, so they run inside the Shield service: camera or
 * microphone switched on while the screen is off (classic spyware behavior), and a memory check
 * every minute. Callbacks only; nothing polls except the one-minute memory read.
 */
class LiveWatch(private val ctx: Context) {
    private val handler = Handler(Looper.getMainLooper())
    private val power = ctx.getSystemService(PowerManager::class.java)
    private val audio = ctx.getSystemService(AudioManager::class.java)
    private val cameras = ctx.getSystemService(CameraManager::class.java)
    private var startedAt = 0L
    private var lastCamera = 0L
    private var lastMic = 0L
    private var recording = false

    private val cameraCb = object : CameraManager.AvailabilityCallback() {
        override fun onCameraUnavailable(cameraId: String) {
            val now = System.currentTimeMillis()
            if (now - startedAt < 3000 || power.isInteractive || now - lastCamera < 60_000) return
            lastCamera = now
            Bg.fire {
                val who = BackgroundWatch.servicesNow(ctx).joinToString(", ") { label(it) }
                val title = ctx.getString(R.string.watch_camera_title)
                val detail = ctx.getString(R.string.watch_camera_detail) +
                    (if (who.isNotEmpty()) ctx.getString(R.string.watch_running_bg, who) else "") +
                    ctx.getString(R.string.watch_scan_hint)
                EventLog.add(ctx, Kind.CAMERA, null, title, detail)
                Notifier.alert(ctx, 3902, title, detail, MainActivity.TAB_MONITOR)
            }
        }
    }

    private val micCb = object : AudioManager.AudioRecordingCallback() {
        override fun onRecordingConfigChanged(configs: MutableList<AudioRecordingConfiguration>) {
            val now = System.currentTimeMillis()
            val active = configs.isNotEmpty()
            val started = active && !recording
            recording = active
            if (!started || power.isInteractive || now - lastMic < 60_000) return
            // Phone and video calls record with the screen off by design.
            if (audio.mode == AudioManager.MODE_IN_CALL || audio.mode == AudioManager.MODE_IN_COMMUNICATION) return
            lastMic = now
            Bg.fire {
                val who = BackgroundWatch.servicesNow(ctx).joinToString(", ") { label(it) }
                val title = ctx.getString(R.string.watch_mic_title)
                val detail = ctx.getString(R.string.watch_mic_detail) +
                    (if (who.isNotEmpty()) ctx.getString(R.string.watch_running_bg, who) else "") +
                    ctx.getString(R.string.watch_scan_hint)
                EventLog.add(ctx, Kind.MIC, null, title, detail)
                Notifier.alert(ctx, 3903, title, detail, MainActivity.TAB_MONITOR)
            }
        }
    }

    private val memTick = object : Runnable {
        override fun run() {
            Bg.fire { BackgroundWatch.memoryCheck(ctx, BackgroundWatch.servicesNow(ctx)) }
            handler.postDelayed(this, 60_000)
        }
    }

    private fun label(pkg: String) = runCatching {
        ctx.packageManager.getApplicationLabel(ctx.packageManager.getApplicationInfo(pkg, 0)).toString()
    }.getOrDefault(pkg)

    fun start() {
        if (!BackgroundWatch.isEnabled(ctx)) return
        startedAt = System.currentTimeMillis()
        runCatching { cameras.registerAvailabilityCallback(cameraCb, handler) }
        runCatching { audio.registerAudioRecordingCallback(micCb, handler) }
        handler.postDelayed(memTick, 60_000)
    }

    fun stop() {
        runCatching { cameras.unregisterAvailabilityCallback(cameraCb) }
        runCatching { audio.unregisterAudioRecordingCallback(micCb) }
        handler.removeCallbacks(memTick)
    }
}

/** After a reboot or an app update: bring the Shield back if the user had it on, and re-arm the watch. */
class BootReceiver : android.content.BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED && intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        BackgroundWatch.schedule(ctx)
        if (app.ghostwall.Prefs(ctx).shieldWanted && android.net.VpnService.prepare(ctx) == null) {
            runCatching { app.ghostwall.shield.ShieldVpnService.start(ctx) }
        }
    }
}
