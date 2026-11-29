package app.ghostwall.ui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.os.PowerManager
import android.provider.Settings
import android.text.format.DateUtils
import android.view.View
import android.widget.LinearLayout
import app.ghostwall.Bg
import app.ghostwall.MainActivity
import app.ghostwall.R
import app.ghostwall.core.Fmt
import app.ghostwall.monitor.AppUse
import app.ghostwall.monitor.Sample
import app.ghostwall.monitor.SystemSampler
import app.ghostwall.shield.ShieldStats
import app.ghostwall.shield.ShieldVpnService
import app.ghostwall.watch.BackgroundWatch
import app.ghostwall.watch.EventLog
import app.ghostwall.watch.Kind
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.R as M
import java.util.Locale

class MonitorScreen(a: MainActivity) : Screen(a) {
    private val sampler = SystemSampler(a)
    private val scroll = a.scrollColumn()
    override val root: View = scroll.first
    private val col = scroll.second
    private val memHead = a.text("", M.attr.textAppearanceTitleMedium)
    private val chart = RamChart(a)
    private val memLines = a.column()
    private val sysPanel = a.panel()
    /**
     * Rows are created once, in a fixed order, and only their text changes afterwards: the
     * once-a-second refresh allocates no views. A null value hides the row.
     */
    private val rows = HashMap<Int, LinearLayout>()

    private val appsBox = a.column()
    private val watchBox = a.column()
    private var lastApps = 0L
    private var busy = false

    private val tick = object : Runnable {
        override fun run() {
            if (!busy) {
                busy = true
                Bg.run({ sampler.sample() }) { r -> busy = false; r.getOrNull()?.let(::render) }
            }
            if (System.currentTimeMillis() - lastApps > 60_000) { renderApps(); renderWatch() }
            // Every 2 s: phone-wide memory and network numbers don't need more, and it halves the cost.
            Bg.main.postDelayed(this, 2000)
        }
    }

    init {
        col.addView(a.section(a.getString(R.string.monitor_section_watch)))
        col.addView(watchBox)
        col.addView(a.section(a.getString(R.string.monitor_section_memory)))
        val mem = a.panel()
        mem.addView(memHead)
        mem.addView(chart, LinearLayout.LayoutParams(MATCH, a.dp(132)).apply { setMargins(0, a.dp(12), 0, a.dp(8)) })
        mem.addView(memLines)
        col.addView(mem)
        col.addView(a.prose(a.getString(R.string.monitor_low_mark_hint)))
        col.addView(a.section(a.getString(R.string.monitor_section_system)))
        col.addView(sysPanel)
        buildRows()
        col.addView(a.section(a.getString(R.string.monitor_section_apps)))
        col.addView(appsBox)
    }

    override fun onShow() {
        lastApps = 0
        Bg.main.removeCallbacks(tick)
        tick.run()
    }

    override fun onHide() { Bg.main.removeCallbacks(tick) }

    private fun render(s: Sample) {
        val used = s.memTotal - s.memAvail
        val pct = if (s.memTotal > 0) (used * 100 / s.memTotal).toInt() else 0
        memHead.text = a.getString(R.string.monitor_mem_head, pct, Fmt.bytes(used), Fmt.bytes(s.memTotal))
        chart.push(pct / 100f, s.lowMemory) // one point per 2 s sample: 120 points = 4 minutes

        put(R.string.monitor_key_available, Fmt.bytes(s.memAvail), if (s.lowMemory) M.attr.colorError else M.attr.colorOnSurface)
        put(R.string.monitor_key_cached, Fmt.bytes(s.cached), M.attr.colorOnSurface)
        put(R.string.monitor_key_swap, if (s.swapTotal > 0) a.getString(R.string.monitor_swap_value, Fmt.bytes(s.swapTotal - s.swapFree), Fmt.bytes(s.swapTotal)) else null, M.attr.colorOnSurface)
        put(R.string.monitor_key_low_mark, Fmt.bytes(s.lowThreshold), M.attr.colorOnSurfaceVariant)
        put(R.string.monitor_key_ghostwall, Fmt.bytes(s.ownPssKb * 1024), M.attr.colorPrimary)

        val cpu = if (s.cpuMhzAvg != null) a.getString(R.string.monitor_cpu_avg, s.cores, s.cpuMhzAvg, s.cpuMhzMax)
        else a.getString(R.string.monitor_cpu_hidden, s.cores)
        put(R.string.monitor_key_cpu, cpu, M.attr.colorOnSurface)
        val heat = s.thermal?.let { thermal(it) }
        put(R.string.monitor_key_heat, heat?.first, heat?.second ?: M.attr.colorOnSurface)
        put(R.string.monitor_key_battery, if (s.batteryPct < 0) null else String.format(Locale.US, a.getString(R.string.monitor_battery), s.batteryPct, s.batteryTempC,
            if (s.charging) a.getString(R.string.monitor_charging) else ""), if (s.batteryTempC >= 42f) M.attr.colorError else M.attr.colorOnSurface)
        put(R.string.monitor_key_storage, if (s.storageTotal <= 0) null else a.getString(R.string.monitor_storage_value, Fmt.bytes(s.storageTotal - s.storageFree), Fmt.bytes(s.storageFree)),
            if (s.storageFree * 10 < s.storageTotal) M.attr.colorTertiary else M.attr.colorOnSurface)
        put(R.string.monitor_key_network, a.getString(R.string.monitor_network_value, Fmt.rate(s.rxRate), Fmt.rate(s.txRate)), M.attr.colorOnSurface)
        put(R.string.monitor_key_uptime, Fmt.duration(s.uptimeMs), M.attr.colorOnSurface)
    }

    private fun buildRows() {
        for (k in intArrayOf(R.string.monitor_key_available, R.string.monitor_key_cached, R.string.monitor_key_swap,
            R.string.monitor_key_low_mark, R.string.monitor_key_ghostwall)) rows[k] = a.kv(a.getString(k), "", M.attr.colorOnSurface).also { memLines.addView(it) }
        for (k in intArrayOf(R.string.monitor_key_cpu, R.string.monitor_key_heat, R.string.monitor_key_battery,
            R.string.monitor_key_storage, R.string.monitor_key_network, R.string.monitor_key_uptime)) rows[k] = a.kv(a.getString(k), "", M.attr.colorOnSurface).also { sysPanel.addView(it) }
        rows.values.forEach { it.visibility = View.GONE }
    }

    private fun put(key: Int, value: String?, color: Int) {
        val r = rows[key] ?: return
        if (value == null) { r.visibility = View.GONE; return }
        r.visibility = View.VISIBLE
        r.setKv(value, color)
    }

    private fun thermal(t: Int) = when (t) {
        PowerManager.THERMAL_STATUS_NONE -> a.getString(R.string.monitor_thermal_normal) to M.attr.colorPrimary
        PowerManager.THERMAL_STATUS_LIGHT -> a.getString(R.string.monitor_thermal_warm) to M.attr.colorOnSurface
        PowerManager.THERMAL_STATUS_MODERATE -> a.getString(R.string.monitor_thermal_hot) to M.attr.colorTertiary
        else -> a.getString(R.string.monitor_thermal_vhot) to M.attr.colorError
    }

    private fun renderApps() {
        lastApps = System.currentTimeMillis()
        if (!sampler.hasUsageAccess()) {
            appsBox.removeAllViews()
            appsBox.addView(a.prose(a.getString(R.string.monitor_apps_no_access)))
            appsBox.addView(a.buttonRow(a.button(a.getString(R.string.monitor_grant), TONAL) { a.openSettings(Settings.ACTION_USAGE_ACCESS_SETTINGS) }))
            return
        }
        Bg.run({ Triple(sampler.screenTimeToday(), sampler.dataToday(), backgroundUploads()) }) { r ->
            appsBox.removeAllViews()
            val (time, data, bgUp) = r.getOrNull() ?: Triple(emptyList<AppUse>(), emptyList(), emptyList())
            appsBox.addView(a.text(a.getString(R.string.monitor_screen_time), M.attr.textAppearanceLabelLarge, M.attr.colorOnSurfaceVariant).apply {
                setPadding(a.dp(16), a.dp(4), a.dp(16), a.dp(4))
            })
            appsBox.addView(usePanel(time) { Fmt.duration(it) })
            appsBox.addView(a.text(a.getString(R.string.monitor_data_used), M.attr.textAppearanceLabelLarge, M.attr.colorOnSurfaceVariant).apply {
                setPadding(a.dp(16), a.dp(16), a.dp(16), a.dp(4))
            })
            appsBox.addView(usePanel(data) { Fmt.bytes(it) })
            appsBox.addView(a.text(a.getString(R.string.monitor_bg_uploaded), M.attr.textAppearanceLabelLarge, M.attr.colorOnSurfaceVariant).apply {
                setPadding(a.dp(16), a.dp(16), a.dp(16), a.dp(4))
            })
            appsBox.addView(usePanel(bgUp) { Fmt.bytes(it) })
            appsBox.addView(a.prose(a.getString(R.string.monitor_bg_hint)))
        }
    }

    private fun backgroundUploads(): List<AppUse> =
        BackgroundWatch.backgroundUploadsToday(a).entries.filter { it.value > 0 }
            .sortedByDescending { it.value }.take(6)
            .mapNotNull { (uid, bytes) ->
                val pkg = BackgroundWatch.pkgOf(a, uid) ?: return@mapNotNull null
                AppUse(pkg, runCatching { a.packageManager.getApplicationLabel(a.packageManager.getApplicationInfo(pkg, 0)).toString() }.getOrDefault(pkg), bytes)
            }

    private fun renderWatch() {
        watchBox.removeAllViews()
        if (!sampler.hasUsageAccess()) {
            watchBox.addView(a.prose(a.getString(R.string.monitor_watch_no_access)))
            watchBox.addView(a.buttonRow(a.button(a.getString(R.string.monitor_grant), TONAL) { a.openSettings(Settings.ACTION_USAGE_ACCESS_SETTINGS) }))
            return
        }
        val on = BackgroundWatch.isEnabled(a)
        val sw = MaterialSwitch(a).apply {
            text = a.getString(R.string.monitor_watch_switch)
            setTextAppearance(a.attrStyle(M.attr.textAppearanceTitleMedium))
            minimumHeight = a.dp(56)
            setPadding(a.dp(16), 0, a.dp(16), 0)
            isChecked = on
            setOnCheckedChangeListener { _, v ->
                if (v) a.askNotifications()
                BackgroundWatch.enable(a, v)
                ShieldVpnService.reload(a)
                if (v) Bg.run({ BackgroundWatch.check(a) }) { renderWatch() } else renderWatch()
            }
        }
        watchBox.addView(sw)
        val p = a.panel()
        val last = BackgroundWatch.lastCheck(a)
        p.addView(a.kv(a.getString(R.string.monitor_key_checks), if (!on) a.getString(R.string.monitor_checks_off) else if (last == 0L) a.getString(R.string.monitor_checks_first)
            else a.getString(R.string.monitor_checks_last, (if (System.currentTimeMillis() - last < 60_000) a.getString(R.string.monitor_just_now)
                else DateUtils.getRelativeTimeSpanString(last, System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS))),
            if (on) M.attr.colorPrimary else M.attr.colorTertiary))
        p.addView(a.kv(a.getString(R.string.monitor_key_live), if (!on) a.getString(R.string.monitor_live_off) else if (ShieldStats.running) a.getString(R.string.monitor_live_on) else a.getString(R.string.monitor_live_shield),
            if (on && ShieldStats.running) M.attr.colorPrimary else M.attr.colorOnSurfaceVariant) { a.goTo(MainActivity.TAB_SHIELD) })
        watchBox.addView(p)

        val events = EventLog.read(a).filter { it.kind != Kind.CHECK }.takeLast(15).reversed()
        if (events.isEmpty()) {
            watchBox.addView(a.prose(a.getString(if (on) R.string.monitor_quiet_on else R.string.monitor_quiet_off)))
        } else events.forEachIndexed { i, e ->
            if (i > 0) watchBox.addView(a.divider())
            val time = DateUtils.formatDateTime(a, e.time, DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_ABBREV_MONTH)
            val (icon, color) = when (e.kind) {
                Kind.UPLOAD -> R.drawable.ic_upload to M.attr.colorTertiary
                Kind.CAMERA -> R.drawable.ic_photo_camera to M.attr.colorError
                Kind.MIC -> R.drawable.ic_mic to M.attr.colorError
                Kind.DRAIN -> R.drawable.ic_battery_alert to M.attr.colorTertiary
                Kind.MEMORY -> R.drawable.ic_memory to M.attr.colorTertiary
                Kind.SERVICE, Kind.CHECK -> R.drawable.ic_sync to M.attr.colorOnSurfaceVariant
            }
            val pkg = e.pkg?.takeIf { e.kind == Kind.UPLOAD || e.kind == Kind.SERVICE }
            watchBox.addView(a.infoRow(icon, color, e.title, "$time · ${e.detail}", if (pkg != null) a.getString(R.string.monitor_ignore) else null,
                pkg?.let { { BackgroundWatch.ignore(a, it); a.snack(a.getString(R.string.monitor_ignore_done)); renderWatch() } }))
        }
        val buttons = mutableListOf<View>()
        if (on) buttons += a.button(a.getString(R.string.monitor_check_now), OUTLINED) {
            it.isEnabled = false
            Bg.run({ BackgroundWatch.check(a) }) { r ->
                val n = r.getOrDefault(0)
                a.snack(if (n == 0) a.getString(R.string.monitor_checked_none) else a.getString(if (n == 1) R.string.monitor_checked_one else R.string.monitor_checked_many, n))
                renderWatch()
            }
        }
        if (events.isNotEmpty()) buttons += a.button(a.getString(R.string.monitor_clear), TEXT_BTN) { EventLog.clear(a); renderWatch() }
        val ignored = BackgroundWatch.ignored(a)
        if (ignored.isNotEmpty()) buttons += a.button(a.getString(R.string.monitor_unignore, ignored.size), TEXT_BTN) {
            ignored.forEach { BackgroundWatch.unignore(a, it) }; renderWatch()
        }
        if (buttons.isNotEmpty()) watchBox.addView(a.buttonRow(*buttons.toTypedArray()))
    }

    private fun usePanel(items: List<AppUse>, fmt: (Long) -> String) = a.panel().apply {
        if (items.isEmpty()) addView(a.text(a.getString(R.string.monitor_nothing_today), color = M.attr.colorOnSurfaceVariant))
        items.forEach { u ->
            addView(LinearLayout(a).apply {
                orientation = LinearLayout.HORIZONTAL
                minimumHeight = a.dp(32)
                gravity = android.view.Gravity.CENTER_VERTICAL
                addView(a.text(u.label).apply { maxLines = 1; ellipsize = android.text.TextUtils.TruncateAt.END },
                    LinearLayout.LayoutParams(0, WRAP, 1f))
                addView(a.styled(fmt(u.value), R.style.TextAppearance_Gw_Data))
            })
        }
    }
}

/**
 * Two minutes of memory use as a line. Fixed-size ring buffer and one reused Path:
 * redrawing allocates nothing.
 */
class RamChart(ctx: Context) : View(ctx) {
    private val values = FloatArray(120)
    private var count = 0
    private var head = 0
    private var low = false
    private val path = Path()
    private val fill = Path()
    private val line = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE; strokeWidth = ctx.dp(2).toFloat(); strokeJoin = Paint.Join.ROUND
    }
    private val area = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val grid = Paint().apply { strokeWidth = 1f }
    private val label = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textSize = ctx.resources.displayMetrics.scaledDensity * 11
        typeface = ctx.resources.getFont(R.font.mono)
    }

    init {
        // Cache the drawn chart on the GPU: other redraws (cursor blink, text updates) reuse the
        // image instead of re-tessellating a 120-point anti-aliased path several times a second.
        setLayerType(LAYER_TYPE_HARDWARE, null)
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_YES
        contentDescription = ctx.getString(R.string.monitor_chart_desc)
    }

    private var lastPct = -1

    fun push(v: Float, lowMemory: Boolean) {
        values[head] = v.coerceIn(0f, 1f)
        head = (head + 1) % values.size
        if (count < values.size) count++
        low = lowMemory
        val pct = (v * 100).toInt()
        if (pct != lastPct) { lastPct = pct; contentDescription = context.getString(R.string.monitor_chart_desc_now, pct) }
        invalidate()
    }

    override fun onDraw(c: Canvas) {
        val w = width.toFloat(); val h = height.toFloat()
        val labelW = label.measureText("100%") + context.dp(8)
        val plotW = w - labelW
        grid.color = attrColor(M.attr.colorOutlineVariant)
        label.color = attrColor(M.attr.colorOnSurfaceVariant)
        for (i in 0..4) {
            val y = h - h * i / 4f
            c.drawLine(labelW, y.coerceIn(0.5f, h - 0.5f), w, y.coerceIn(0.5f, h - 0.5f), grid)
        }
        c.drawText("100%", 0f, label.textSize, label)
        c.drawText("50%", 0f, h / 2 + label.textSize / 3, label)
        c.drawText("0%", 0f, h - 2f, label)
        if (count < 2) return

        val color = attrColor(if (low) M.attr.colorError else M.attr.colorPrimary)
        line.color = color
        area.color = (color and 0x00FFFFFF) or 0x24000000
        path.rewind(); fill.rewind()
        val step = plotW / (values.size - 1)
        val start = values.size - count
        for (i in 0 until count) {
            val v = values[(head - count + i + values.size) % values.size]
            val x = labelW + (start + i) * step
            val y = h - v * h
            if (i == 0) { path.moveTo(x, y); fill.moveTo(x, h); fill.lineTo(x, y) } else { path.lineTo(x, y); fill.lineTo(x, y) }
        }
        fill.lineTo(w, h); fill.close()
        c.drawPath(fill, area)
        c.drawPath(path, line)
    }
}
