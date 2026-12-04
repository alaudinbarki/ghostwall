package app.ghostwall.ui

import android.text.format.DateUtils
import android.view.View
import android.widget.LinearLayout
import app.ghostwall.Bg
import app.ghostwall.MainActivity
import app.ghostwall.R
import app.ghostwall.Store
import app.ghostwall.audit.Check
import app.ghostwall.audit.DeviceAuditor
import app.ghostwall.audit.Level
import app.ghostwall.core.UnlockPolicy
import app.ghostwall.core.Verdict
import app.ghostwall.guard.UnlockLog
import app.ghostwall.guard.UnlockWatchAdmin
import app.ghostwall.shield.ShieldStats
import com.google.android.material.R as M

abstract class Screen(val a: MainActivity) {
    abstract val root: View
    open fun onShow() {}
    open fun onHide() {}
}

class StatusScreen(a: MainActivity) : Screen(a) {
    private val scroll = a.scrollColumn()
    override val root: View = scroll.first
    private val col = scroll.second
    private val readout = a.panel()
    private val checksBox = a.column()
    private val unlockBox = a.column()

    private val hardened = HardenedSection(a)
    private val check = CheckPanel(a)

    init {
        col.addView(a.section(a.getString(R.string.status_section_status)))
        col.addView(readout)
        col.addView(a.section(a.getString(R.string.status_section_check)))
        col.addView(check.view)
        col.addView(a.section(a.getString(R.string.status_section_checks)))
        col.addView(checksBox)
        col.addView(a.section(a.getString(R.string.hard_section)))
        col.addView(hardened.view)
        col.addView(a.section(a.getString(R.string.status_section_unlock)))
        col.addView(unlockBox)
        col.addView(a.section(a.getString(R.string.status_section_privacy)))
        col.addView(com.google.android.material.materialswitch.MaterialSwitch(a).apply {
            text = a.getString(R.string.status_shots)
            setTextAppearance(a.attrStyle(com.google.android.material.R.attr.textAppearanceTitleSmall))
            minimumHeight = a.dp(56)
            setPadding(a.dp(16), 0, a.dp(16), 0)
            isChecked = !app.ghostwall.Prefs(a).allowScreenshots
            setOnCheckedChangeListener { _, block -> app.ghostwall.Prefs(a).allowScreenshots = !block; a.protectWindow() }
        })
        col.addView(a.prose(a.getString(R.string.status_shots_detail)))
        col.addView(a.prose(a.getString(R.string.status_privacy)))
        checksBox.addView(a.prose(a.getString(R.string.status_checking)))
    }

    override fun onShow() {
        renderReadout()
        renderUnlock()
        hardened.render()
        val cached = Store.checks
        if (cached != null && System.currentTimeMillis() - Store.checksAt < Store.CHECKS_FRESH_MS) { renderChecks(cached); return }
        Bg.run({ DeviceAuditor.run(a) }) { r ->
            r.getOrNull()?.let { Store.checks = it; Store.checksAt = System.currentTimeMillis(); renderChecks(it); renderReadout() }
                ?: run { checksBox.removeAllViews(); checksBox.addView(a.prose(a.getString(R.string.status_read_failed, r.exceptionOrNull()?.message))) }
        }
    }

    private fun renderReadout() {
        readout.removeAllViews()
        val shield = if (ShieldStats.running) a.getString(R.string.status_shield_on, "%,d".format(ShieldStats.blocked.get())) else a.getString(R.string.status_shield_off)
        readout.addView(a.kv(a.getString(R.string.status_key_shield), shield, if (ShieldStats.running) M.attr.colorPrimary else M.attr.colorTertiary) {
            a.goTo(MainActivity.TAB_SHIELD)
        })

        val scan = Store.scan
        val (appsText, appsColor) = if (scan == null) a.getString(R.string.status_apps_none) to M.attr.colorOnSurfaceVariant else {
            val high = scan.count { it.verdict >= Verdict.HIGH }
            val review = scan.count { it.verdict == Verdict.REVIEW }
            val malware = scan.count { it.verdict == Verdict.MALWARE }
            when {
                malware > 0 -> a.getString(R.string.status_apps_malware, malware) to M.attr.colorError
                high > 0 -> a.getString(R.string.status_apps_high, high, review) to M.attr.colorError
                review > 0 -> a.getString(R.string.status_apps_review, review) to M.attr.colorTertiary
                else -> a.getString(R.string.status_apps_clear, scan.size) to M.attr.colorPrimary
            }
        }
        readout.addView(a.kv(a.getString(R.string.status_key_apps), appsText, appsColor) { a.goTo(MainActivity.TAB_APPS) })

        val checks = Store.checks
        val (devText, devColor) = if (checks == null) a.getString(R.string.status_device_checking) to M.attr.colorOnSurfaceVariant else {
            val risk = checks.count { it.level == Level.RISK }
            val warn = checks.count { it.level == Level.WARN }
            when {
                risk > 0 -> a.getString(R.string.status_device_risk, risk, warn) to M.attr.colorError
                warn > 0 -> a.getString(R.string.status_device_warn, warn) to M.attr.colorTertiary
                else -> a.getString(R.string.status_device_ok, checks.size) to M.attr.colorPrimary
            }
        }
        readout.addView(a.kv(a.getString(R.string.status_key_device), devText, devColor))

        val (unlockText, unlockColor) = if (!UnlockWatchAdmin.isActive(a)) a.getString(R.string.status_unlocks_off) to M.attr.colorTertiary else {
            val n = UnlockPolicy.failuresSince(UnlockLog.read(a), System.currentTimeMillis() - DateUtils.DAY_IN_MILLIS)
            (if (n == 0) a.getString(R.string.status_unlocks_none) else a.getString(R.string.status_unlocks_wrong, n)) to (if (n == 0) M.attr.colorPrimary else M.attr.colorError)
        }
        readout.addView(a.kv(a.getString(R.string.status_key_unlocks), unlockText, unlockColor))

        val (watchText, watchColor) = if (!app.ghostwall.watch.BackgroundWatch.isEnabled(a)) a.getString(R.string.status_watch_off) to M.attr.colorTertiary else {
            val n = app.ghostwall.watch.EventLog.alertsSince(a, System.currentTimeMillis() - DateUtils.DAY_IN_MILLIS)
            (if (n == 0) a.getString(R.string.status_watch_quiet) else a.getString(R.string.status_watch_findings, n)) to (if (n == 0) M.attr.colorPrimary else M.attr.colorTertiary)
        }
        readout.addView(a.kv(a.getString(R.string.status_key_watch), watchText, watchColor) { a.goTo(MainActivity.TAB_MONITOR) })
    }

    private fun renderChecks(checks: List<Check>) {
        checksBox.removeAllViews()
        checks.forEachIndexed { i, c ->
            if (i > 0) checksBox.addView(a.divider())
            val action = c.settingsAction?.takeIf { c.level >= Level.WARN }
            checksBox.addView(a.infoRow(levelIcon(c.level), levelColorAttr(c.level), c.title, c.detail,
                if (action != null) a.getString(R.string.status_open) else null, action?.let { { Store.checksAt = 0; a.openSettings(it) } }))
        }
    }

    private fun renderUnlock() {
        unlockBox.removeAllViews()
        if (!UnlockWatchAdmin.isActive(a)) {
            unlockBox.addView(a.prose(a.getString(R.string.status_unlock_intro)))
            unlockBox.addView(a.buttonRow(a.button(a.getString(R.string.status_unlock_turn_on)) {
                a.askNotifications()
                a.requestAdmin(UnlockWatchAdmin.enableIntent(a)) { renderUnlock(); renderReadout() }
            }))
            return
        }
        val log = UnlockLog.read(a).takeLast(8).reversed()
        unlockBox.addView(a.prose(if (log.isEmpty()) a.getString(R.string.status_unlock_empty)
            else a.getString(R.string.status_unlock_latest)))
        val panel = a.panel()
        log.forEach { (t, ok) ->
            val time = DateUtils.formatDateTime(a, t, DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_ABBREV_MONTH)
            panel.addView(a.kv(a.getString(if (ok) R.string.status_key_unlocked else R.string.status_key_wrong), time, if (ok) M.attr.colorOnSurface else M.attr.colorError))
        }
        if (log.isNotEmpty()) unlockBox.addView(panel)
        unlockBox.addView(a.buttonRow(
            a.button(a.getString(R.string.status_clear_log), OUTLINED) { UnlockLog.clear(a); renderUnlock(); renderReadout() },
            a.button(a.getString(R.string.status_turn_off), TEXT_BTN) {
                // As device owner the admin role can't be dropped on its own; leaving hardened mode does it.
                if (app.ghostwall.guard.HardenedMode.isDeviceOwner(a)) { a.snack(a.getString(R.string.unlock_owner_note)); return@button }
                runCatching { UnlockWatchAdmin.disable(a) }
                Bg.main.postDelayed({ renderUnlock(); renderReadout() }, 400)
            },
        ).apply { (layoutParams as? LinearLayout.LayoutParams)?.topMargin = a.dp(8) })
    }
}
