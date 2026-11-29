package app.ghostwall.ui

import android.net.ConnectivityManager
import android.os.Build
import android.provider.Settings
import android.text.format.DateUtils
import android.view.View
import android.widget.LinearLayout
import app.ghostwall.Bg
import app.ghostwall.MainActivity
import app.ghostwall.Prefs
import app.ghostwall.R
import app.ghostwall.core.AppActivity
import app.ghostwall.core.Fmt
import app.ghostwall.shield.Blocklist
import app.ghostwall.shield.ListSource
import app.ghostwall.shield.ShieldStats
import app.ghostwall.shield.ShieldVpnService
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.chip.Chip
import com.google.android.material.chip.ChipGroup
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.R as M

class ShieldScreen(a: MainActivity) : Screen(a) {
    private val prefs = Prefs(a)
    private val scroll = a.scrollColumn()
    override val root: View = scroll.first
    private val col = scroll.second
    private val toggle = switch(R.string.shield_toggle)
    private val dohSwitch = switch(R.string.shield_doh_switch)
    private val counters = a.panel()
    // Created once, updated in place every second.
    private val rowState = a.kv(a.getString(R.string.shield_key_state), "", M.attr.colorTertiary)
    private val rowLookups = a.kv(a.getString(R.string.shield_key_lookups), "", M.attr.colorOnSurface)
    private val rowBlocked = a.kv(a.getString(R.string.shield_key_blocked), "", M.attr.colorPrimary)
    private val rowResolver = a.kv(a.getString(R.string.shield_key_resolver), "", M.attr.colorOnSurface)
    private val warnings = a.column()
    /** Shown only while encrypted lookups fail; built once, toggled by the 1 s tick. */
    private val encWarn = a.column().apply { visibility = View.GONE }
    private val appsBox = a.column()
    private val cutOffBox = a.column()
    private val lists = a.column()
    private val recentBox = a.column()
    private val allowBox = a.column()
    private var lastRecent: List<String> = emptyList()
    private var lastAppsSig = ""
    private val labels = HashMap<Int, String>()
    private var busyList: ListSource? = null
    private var ticks = 0
    /** True while code (not the user) changes a switch, so listeners ignore it. */
    private var syncing = false

    private fun switch(text: Int) = MaterialSwitch(a).apply {
        this.text = a.getString(text)
        setTextAppearance(a.attrStyle(M.attr.textAppearanceTitleMedium))
        minimumHeight = a.dp(56)
        setPadding(a.dp(16), 0, a.dp(16), 0)
    }

    private fun setSwitch(sw: MaterialSwitch, on: Boolean) {
        if (sw.isChecked == on) return
        syncing = true; sw.isChecked = on; syncing = false
    }

    private val tick = object : Runnable {
        override fun run() {
            renderCounters()
            renderRecent()
            if (ticks++ % 3 == 0) renderApps() // per-app list: every 3 s, and only if it changed
            Bg.main.postDelayed(this, 1000)
        }
    }

    init {
        col.addView(toggle, LinearLayout.LayoutParams(MATCH, WRAP).apply { topMargin = a.dp(8) })
        col.addView(a.prose(a.getString(R.string.shield_intro)))
        counters.addView(rowState); counters.addView(rowLookups); counters.addView(rowBlocked); counters.addView(rowResolver)
        col.addView(counters)
        col.addView(encWarn)
        col.addView(warnings)
        encWarn.addView(a.infoRow(R.drawable.ic_warning, M.attr.colorError, a.getString(R.string.shield_enc_failing_title),
            a.getString(R.string.shield_enc_failing_detail)))
        encWarn.addView(a.buttonRow(
            a.button(a.getString(R.string.shield_enc_switch_resolver), TONAL) {
                prefs.upstream = if (prefs.upstream == "cloudflare") "quad9" else "cloudflare"
                ShieldVpnService.reload(a); a.snack(a.getString(R.string.shield_enc_switched)); onShow()
            },
            a.button(a.getString(R.string.shield_enc_turn_off), TEXT_BTN) {
                prefs.encryptedDns = false; setSwitch(dohSwitch, false); ShieldVpnService.reload(a)
            },
        ).apply { setPadding(a.dp(56), 0, a.dp(16), a.dp(8)) })

        col.addView(a.section(a.getString(R.string.shield_section_dns)))
        col.addView(dohSwitch)
        col.addView(a.prose(a.getString(R.string.shield_doh_hint)))
        col.addView(a.prose(a.getString(R.string.shield_dns_hint)))
        val group = ChipGroup(a).apply { isSingleSelection = true; isSelectionRequired = true }
        fun chip(label: String, key: String) = Chip(a, null, M.attr.chipStyle).apply {
            text = label; isCheckable = true; isCheckedIconVisible = false; isChecked = prefs.upstream == key
            setOnCheckedChangeListener { _, on -> if (on) { prefs.upstream = key; ShieldVpnService.reload(a) } }
        }
        group.addView(chip(a.getString(R.string.shield_chip_quad9), "quad9"))
        group.addView(chip(a.getString(R.string.shield_chip_cloudflare), "cloudflare"))
        col.addView(group, LinearLayout.LayoutParams(MATCH, WRAP).apply { setMargins(a.dp(16), 0, a.dp(16), 0) })

        col.addView(a.section(a.getString(R.string.shield_section_apps)))
        col.addView(a.prose(a.getString(R.string.shield_apps_hint)))
        col.addView(appsBox)
        col.addView(a.section(a.getString(R.string.shield_section_cut_off)))
        col.addView(cutOffBox)

        col.addView(a.section(a.getString(R.string.shield_section_lists)))
        col.addView(lists)
        col.addView(a.section(a.getString(R.string.shield_section_recent)))
        col.addView(recentBox)
        col.addView(a.section(a.getString(R.string.shield_section_allowed)))
        col.addView(allowBox)
        col.addView(a.section(a.getString(R.string.shield_section_keep)))
        col.addView(a.prose(a.getString(R.string.shield_keep_text)))
        col.addView(a.buttonRow(a.button(a.getString(R.string.shield_open_vpn), OUTLINED) { a.openSettings(Settings.ACTION_VPN_SETTINGS) }))

        toggle.setOnCheckedChangeListener { _, on ->
            if (syncing || on == ShieldStats.running) return@setOnCheckedChangeListener
            if (on) {
                a.askNotifications()
                a.withVpnConsent {
                    prefs.shieldWanted = true
                    ShieldVpnService.start(a)
                }
                // If consent is refused, the next tick flips the switch back.
                Bg.main.postDelayed({ setSwitch(toggle, ShieldStats.running || prefs.shieldWanted) }, 1500)
            } else {
                prefs.shieldWanted = false
                // With "always-on + lockdown", stopping Shield would cut the whole phone offline.
                if (app.ghostwall.guard.HardenedMode.isOn(a, app.ghostwall.guard.HardenedMode.Control.VPN_LOCKDOWN))
                    runCatching { app.ghostwall.guard.HardenedMode.set(a, app.ghostwall.guard.HardenedMode.Control.VPN_LOCKDOWN, false) }
                ShieldVpnService.stop(a)
            }
        }
        dohSwitch.setOnCheckedChangeListener { _, on ->
            if (syncing) return@setOnCheckedChangeListener
            prefs.encryptedDns = on
            ShieldVpnService.reload(a)
        }
    }

    override fun onShow() {
        setSwitch(toggle, ShieldStats.running || prefs.shieldWanted)
        setSwitch(dohSwitch, prefs.encryptedDns)
        renderWarnings()
        renderLists()
        renderAllow()
        renderCutOff()
        lastRecent = listOf("-")
        lastAppsSig = ""
        ticks = 0
        Bg.main.removeCallbacks(tick)
        tick.run()
    }

    override fun onHide() { Bg.main.removeCallbacks(tick) }

    private fun renderCounters() {
        val on = ShieldStats.running
        rowLookups.visibility = if (on) View.VISIBLE else View.GONE
        rowBlocked.visibility = if (on) View.VISIBLE else View.GONE
        rowResolver.visibility = if (on) View.VISIBLE else View.GONE
        if (!on) {
            encWarn.visibility = View.GONE
            rowState.setKv(a.getString(if (prefs.shieldWanted) R.string.shield_state_starting else R.string.shield_state_off), M.attr.colorTertiary)
            return
        }
        encWarn.visibility = if (prefs.encryptedDns && ShieldStats.upstreamFailing) View.VISIBLE else View.GONE
        val q = ShieldStats.queries.get()
        val b = ShieldStats.blocked.get()
        rowState.setKv(a.getString(R.string.shield_state_on, Fmt.duration(System.currentTimeMillis() - ShieldStats.startedAt)), M.attr.colorPrimary)
        rowLookups.setKv("%,d".format(q), M.attr.colorOnSurface)
        val chosen = a.getString(if (prefs.upstream == "cloudflare") R.string.resolver_cloudflare else R.string.resolver_quad9)
        val other = a.getString(if (prefs.upstream == "cloudflare") R.string.resolver_quad9 else R.string.resolver_cloudflare)
        rowResolver.setKv(when {
            !prefs.encryptedDns -> a.getString(R.string.shield_resolver_plain, chosen)
            ShieldStats.usingFallback -> a.getString(R.string.shield_resolver_fallback, other, chosen)
            else -> a.getString(R.string.shield_resolver_encrypted, chosen)
        }, if (!prefs.encryptedDns || ShieldStats.usingFallback) M.attr.colorTertiary else M.attr.colorPrimary)
        rowBlocked.setKv("%,d".format(b) + if (q > 0) a.getString(R.string.shield_blocked_pct, b * 100 / q) else "", M.attr.colorPrimary)
        setSwitch(toggle, true)
    }

    private fun renderWarnings() {
        warnings.removeAllViews()
        val name = privateDnsHost() ?: return
        warnings.addView(a.infoRow(R.drawable.ic_warning, M.attr.colorTertiary, a.getString(R.string.shield_warn_title, name),
            a.getString(R.string.shield_warn_detail), a.getString(R.string.shield_open)) {
            a.openSettings("android.settings.WIRELESS_SETTINGS")
        })
    }

    private fun privateDnsHost(): String? {
        if (Build.VERSION.SDK_INT < 28) return null
        runCatching {
            if (Settings.Global.getString(a.contentResolver, "private_dns_mode") == "hostname")
                return Settings.Global.getString(a.contentResolver, "private_dns_specifier") ?: a.getString(R.string.shield_custom_host)
        }
        val cm = a.getSystemService(ConnectivityManager::class.java)
        return cm.activeNetwork?.let { cm.getLinkProperties(it) }?.privateDnsServerName
    }

    // --- apps online / network block ---

    private fun pkgOf(uid: Int): String? = a.packageManager.getPackagesForUid(uid)?.firstOrNull()

    private fun label(uid: Int): String = labels.getOrPut(uid) {
        val pkg = pkgOf(uid) ?: return@getOrPut a.getString(R.string.shield_unknown_app, uid)
        runCatching { a.packageManager.getApplicationLabel(a.packageManager.getApplicationInfo(pkg, 0)).toString() }.getOrDefault(pkg)
    }

    private fun renderApps() {
        if (Build.VERSION.SDK_INT < 29) {
            if (lastAppsSig != "old") { lastAppsSig = "old"; appsBox.removeAllViews(); appsBox.addView(a.prose(a.getString(R.string.shield_apps_old))) }
            return
        }
        val top = ShieldStats.apps.snapshot().take(15)
        val sig = top.joinToString { "${it.uid}:${it.lookups}:${it.blocked}" } + prefs.blockedApps.hashCode()
        if (sig == lastAppsSig) return // nothing changed: no view work at all
        lastAppsSig = sig
        appsBox.removeAllViews()
        if (top.isEmpty()) {
            appsBox.addView(a.prose(a.getString(if (ShieldStats.running) R.string.shield_apps_empty else R.string.shield_recent_off)))
            return
        }
        val blocked = prefs.blockedApps
        top.forEachIndexed { i, e ->
            if (i > 0) appsBox.addView(a.divider())
            val pkg = pkgOf(e.uid)
            val isBlocked = pkg != null && pkg in blocked
            val last = e.recent().firstOrNull()?.first ?: ""
            val row = a.infoRow(if (isBlocked) R.drawable.ic_block else R.drawable.ic_apps,
                if (isBlocked) M.attr.colorError else M.attr.colorOnSurfaceVariant, label(e.uid),
                a.getString(R.string.shield_app_line, "%,d".format(e.lookups), "%,d".format(e.blocked), last),
                if (pkg == null) null else a.getString(if (isBlocked) R.string.shield_unblock else R.string.shield_block),
                pkg?.let { { setBlocked(it, e.uid, !isBlocked) } })
            row.setOnClickListener { showDomains(e) }
            appsBox.addView(row)
        }
    }

    private fun setBlocked(pkg: String, uid: Int, block: Boolean) {
        prefs.blockedApps = if (block) prefs.blockedApps + pkg else prefs.blockedApps - pkg
        ShieldVpnService.restart(a)
        a.snack(a.getString(if (block) R.string.shield_app_blocked_now else R.string.shield_app_allowed_now, label(uid)))
        lastAppsSig = ""; renderApps(); renderCutOff()
    }

    private fun showDomains(e: AppActivity.Entry) {
        val sheet = BottomSheetDialog(a)
        val (sv, c) = a.scrollColumn()
        c.setPadding(0, a.dp(8), 0, a.dp(24))
        c.addView(a.text(label(e.uid), M.attr.textAppearanceTitleLarge).apply { setPadding(a.dp(16), a.dp(8), a.dp(16), a.dp(4)) })
        c.addView(a.section(a.getString(R.string.shield_domains_title)))
        val p = a.panel()
        e.recent().forEach { (d, b) ->
            p.addView(a.kv(if (b) a.getString(R.string.shield_domain_blocked) else "", d, if (b) M.attr.colorError else M.attr.colorOnSurface))
        }
        c.addView(p)
        sheet.setContentView(sv)
        sheet.show()
    }

    private fun renderCutOff() {
        cutOffBox.removeAllViews()
        val blocked = prefs.blockedApps.sorted()
        if (blocked.isEmpty()) { cutOffBox.addView(a.prose(a.getString(R.string.shield_blocked_apps_empty))); return }
        blocked.forEach { pkg ->
            val name = runCatching { a.packageManager.getApplicationLabel(a.packageManager.getApplicationInfo(pkg, 0)).toString() }.getOrDefault(pkg)
            cutOffBox.addView(a.infoRow(R.drawable.ic_block, M.attr.colorError, name, pkg, a.getString(R.string.shield_unblock)) {
                prefs.blockedApps = prefs.blockedApps - pkg
                ShieldVpnService.restart(a)
                lastAppsSig = ""; renderCutOff(); renderApps()
            })
        }
    }

    // --- lists ---

    private fun renderLists() {
        lists.removeAllViews()
        val p = a.panel()
        p.addView(a.kv(a.getString(R.string.shield_key_builtin), a.getString(R.string.shield_builtin_value, Blocklist.builtin(a).size), M.attr.colorOnSurface))
        lists.addView(p)
        for (src in ListSource.entries) {
            val n = Blocklist.count(a, src)
            val on = n > 0
            val status = if (on) a.getString(R.string.list_status_on, "%,d".format(n),
                a.ago(Blocklist.updatedAt(a, src)))
                else a.getString(R.string.list_status_off)
            lists.addView(a.infoRow(if (on) R.drawable.ic_shield else R.drawable.ic_block,
                if (on) M.attr.colorPrimary else M.attr.colorOnSurfaceVariant,
                a.getString(src.title), a.getString(src.detail) + "\n" + status))
            val buttons = mutableListOf<View>()
            if (src.url != null) buttons += a.button(a.getString(if (on) R.string.shield_update else R.string.shield_turn_on), if (on) OUTLINED else TONAL) {
                loadList(src) { Blocklist.download(a, src) }
            } else buttons += a.button(a.getString(R.string.shield_import_file), OUTLINED) {
                a.pickFile { uri -> loadList(src) { a.contentResolver.openInputStream(uri)!!.use { Blocklist.importStream(a, it, src) } } }
            }
            if (on) buttons += a.button(a.getString(R.string.shield_remove), TEXT_BTN) {
                Blocklist.remove(a, src); ShieldVpnService.reload(a); renderLists()
            }
            if (busyList != null) buttons.forEach { it.isEnabled = false }
            lists.addView(a.buttonRow(*buttons.toTypedArray()).apply { setPadding(a.dp(56), 0, a.dp(16), a.dp(8)) })
        }
        lists.addView(a.prose(a.getString(R.string.shield_lists_auto)))
    }

    private fun loadList(src: ListSource, work: () -> Int) {
        if (busyList != null) return
        busyList = src
        renderLists()
        a.snack(a.getString(R.string.shield_loading))
        Bg.run(work) { r ->
            busyList = null
            r.onSuccess { a.snack(a.getString(R.string.shield_loaded, "%,d".format(it))); ShieldVpnService.reload(a) }
                .onFailure { a.snack(a.getString(R.string.shield_load_failed, it.message)) }
            renderLists()
        }
    }

    private fun renderRecent() {
        val recent = ShieldStats.recentBlocked().take(15)
        if (recent == lastRecent) return
        lastRecent = recent
        recentBox.removeAllViews()
        if (recent.isEmpty()) {
            recentBox.addView(a.prose(if (ShieldStats.running) a.getString(R.string.shield_recent_on)
                else a.getString(R.string.shield_recent_off)))
            return
        }
        recent.forEach { d ->
            recentBox.addView(a.infoRow(R.drawable.ic_block, M.attr.colorOnSurfaceVariant, d, null, a.getString(R.string.shield_allow)) {
                prefs.allowlist = prefs.allowlist + d
                ShieldStats.forget(d)
                ShieldVpnService.reload(a)
                renderAllow(); lastRecent = listOf("-"); renderRecent()
                a.snack(a.getString(R.string.shield_allowed_now, d))
            })
        }
    }

    private fun renderAllow() {
        allowBox.removeAllViews()
        val allowed = prefs.allowlist.sorted()
        if (allowed.isEmpty()) {
            allowBox.addView(a.prose(a.getString(R.string.shield_allow_empty)))
            return
        }
        allowed.forEach { d ->
            allowBox.addView(a.infoRow(R.drawable.ic_check_circle, M.attr.colorPrimary, d, null, a.getString(R.string.shield_remove)) {
                prefs.allowlist = prefs.allowlist - d
                ShieldVpnService.reload(a)
                renderAllow()
            })
        }
    }

}
