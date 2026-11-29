package app.ghostwall.ui

import android.content.Intent
import android.graphics.drawable.Drawable
import android.net.Uri
import android.provider.Settings
import android.util.LruCache
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import app.ghostwall.Bg
import app.ghostwall.MainActivity
import app.ghostwall.R
import app.ghostwall.Store
import app.ghostwall.core.AccessGroup
import app.ghostwall.core.Assessment
import app.ghostwall.core.UnusedApps
import app.ghostwall.core.Verdict
import app.ghostwall.scan.AppScanner
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.chip.Chip
import com.google.android.material.chip.ChipGroup
import com.google.android.material.progressindicator.LinearProgressIndicator
import com.google.android.material.R as M

class AppsScreen(a: MainActivity) : Screen(a) {
    override val root = a.column().apply { layoutParams = ViewGroup.LayoutParams(MATCH, MATCH) }
    private val summary = a.text("", M.attr.textAppearanceTitleMedium)
    private val detail = a.prose("")
    private val progress = LinearProgressIndicator(a).apply { visibility = View.GONE; isIndeterminate = false }
    private val scanBtn = a.button(a.getString(R.string.apps_scan)) { scan() }
    private val hashLine = a.text("", color = M.attr.colorOnSurfaceVariant)
    private val chips = ChipGroup(a).apply { isSingleSelection = true; isSelectionRequired = true }
    private val empty = a.prose("").apply { gravity = Gravity.CENTER_HORIZONTAL; setPadding(a.dp(32), a.dp(32), a.dp(32), a.dp(32)) }
    private val adapter = Adapter()
    private val list = RecyclerView(a).apply {
        layoutManager = LinearLayoutManager(a)
        adapter = this@AppsScreen.adapter
        clipToPadding = false
        setPadding(0, 0, 0, a.dp(16))
    }
    private val icons = LruCache<String, Drawable>(80)
    /** 0 = needs attention, 1 = all apps, 2 = access audit. */
    private var mode = 0
    private val accessCol = a.column()
    private val accessScroll = androidx.core.widget.NestedScrollView(a).apply {
        visibility = View.GONE
        addView(accessCol)
    }
    private var scanning = false

    init {
        val head = a.column().apply { setPadding(0, a.dp(4), 0, a.dp(4)) }
        head.addView(summary.apply { setPadding(a.dp(16), a.dp(8), a.dp(16), a.dp(4)) })
        head.addView(detail)
        head.addView(progress, LinearLayout.LayoutParams(MATCH, WRAP).apply { setMargins(a.dp(16), a.dp(4), a.dp(16), a.dp(8)) })
        head.addView(a.buttonRow(scanBtn, a.button(a.getString(R.string.apps_import_hashes), OUTLINED) { importHashes() }))
        head.addView(hashLine.apply { setPadding(a.dp(16), a.dp(4), a.dp(16), 0) })
        fun chip(label: String, m: Int) = Chip(a, null, M.attr.chipStyle).apply {
            text = label; isCheckable = true; isCheckedIconVisible = false
            setOnCheckedChangeListener { _, on -> if (on) { mode = m; render() } }
        }
        chips.addView(chip(a.getString(R.string.apps_chip_attention), 0).apply { isChecked = true })
        chips.addView(chip(a.getString(R.string.apps_chip_all), 1))
        chips.addView(chip(a.getString(R.string.apps_chip_access), 2))
        head.addView(chips, LinearLayout.LayoutParams(MATCH, WRAP).apply { setMargins(a.dp(16), a.dp(8), a.dp(16), 0) })
        root.addView(head)
        root.addView(empty, LinearLayout.LayoutParams(MATCH, WRAP))
        root.addView(list, LinearLayout.LayoutParams(MATCH, 0, 1f))
        root.addView(accessScroll, LinearLayout.LayoutParams(MATCH, 0, 1f))
    }

    override fun onShow() {
        render()
        // Drop apps uninstalled since the scan (e.g. from the Uninstall button) without a rescan.
        val scan = Store.scan ?: return
        Bg.run({
            scan.filter { runCatching { a.packageManager.getPackageInfo(it.facts.packageName, 0) }.isSuccess }
        }) { r -> r.getOrNull()?.let { kept -> if (kept.size != scan.size) { Store.scan = kept; render() } } }
    }

    private fun render() {
        val scan = Store.scan
        val hashes = AppScanner.hashCount(a)
        hashLine.text = if (hashes == 0) a.getString(R.string.apps_hash_none)
        else a.getString(R.string.apps_hash_count, "%,d".format(hashes))
        chips.visibility = if (scan == null) View.GONE else View.VISIBLE
        if (scanning) return
        if (scan == null) {
            summary.text = a.getString(R.string.apps_not_scanned)
            detail.text = a.getString(R.string.apps_not_scanned_detail)
            scanBtn.text = a.getString(R.string.apps_scan)
            show(emptyList(), "")
            return
        }
        val high = scan.count { it.verdict >= Verdict.HIGH }
        val review = scan.count { it.verdict == Verdict.REVIEW }
        val malware = scan.count { it.verdict == Verdict.MALWARE }
        summary.text = if (malware > 0) a.getString(R.string.apps_summary_malware, scan.size, malware, high - malware, review)
            else a.getString(R.string.apps_summary, scan.size, high, review)
        val ago = if (System.currentTimeMillis() - Store.scanAt < 60_000) a.getString(R.string.apps_just_now)
            else android.text.format.DateUtils.getRelativeTimeSpanString(Store.scanAt)
        detail.text = a.getString(R.string.apps_scanned_detail, ago)
        scanBtn.text = a.getString(R.string.apps_scan_again)
        list.visibility = if (mode == 2) View.GONE else View.VISIBLE
        accessScroll.visibility = if (mode == 2) View.VISIBLE else View.GONE
        if (mode == 2) { show(emptyList(), ""); renderAccess(scan); return }
        val items = if (mode == 1) scan else scan.filter { it.verdict != Verdict.OK }
        show(items, if (mode == 1) a.getString(R.string.apps_empty_all) else a.getString(R.string.apps_empty_clear, scan.size))
    }

    // --- access audit: who holds camera, mic, location... and unused apps still holding it ---

    private fun groupLabel(g: AccessGroup) = a.getString(when (g) {
        AccessGroup.CAMERA -> R.string.access_camera
        AccessGroup.MICROPHONE -> R.string.access_mic
        AccessGroup.LOCATION -> R.string.access_location
        AccessGroup.BACKGROUND_LOCATION -> R.string.access_bg_location
        AccessGroup.CONTACTS -> R.string.access_contacts
        AccessGroup.SMS -> R.string.access_sms
        AccessGroup.CALLS -> R.string.access_calls
        AccessGroup.PHONE -> R.string.access_phone
        AccessGroup.FILES -> R.string.access_files
        AccessGroup.CALENDAR -> R.string.access_calendar
        AccessGroup.BODY -> R.string.access_body
        AccessGroup.NEARBY -> R.string.access_nearby
        AccessGroup.OVERLAY -> R.string.access_overlay
        AccessGroup.INSTALL_APPS -> R.string.access_install
    })

    private fun groupIcon(g: AccessGroup) = when (g) {
        AccessGroup.CAMERA -> R.drawable.ic_photo_camera
        AccessGroup.MICROPHONE -> R.drawable.ic_mic
        AccessGroup.OVERLAY, AccessGroup.INSTALL_APPS -> R.drawable.ic_warning
        else -> R.drawable.ic_apps
    }

    private fun renderAccess(scan: List<Assessment>) {
        accessCol.removeAllViews()
        accessCol.addView(a.prose(a.getString(R.string.access_intro)).apply { setPadding(a.dp(16), a.dp(8), a.dp(16), a.dp(8)) })
        // Apps you can see in the drawer, pre-installed ones included (they hold access too);
        // hidden core system components are left out.
        val user = scan.filter { !it.facts.isSystem || it.facts.hasLauncherIcon }
        var shown = 0
        for (g in AccessGroup.entries) {
            val holders = user.filter { g.heldBy(it.facts.grantedPermissions) }
            if (holders.isEmpty()) continue
            shown++
            val names = holders.take(4).joinToString(", ") { it.facts.label } + if (holders.size > 4) ", …" else ""
            val row = a.infoRow(groupIcon(g), M.attr.colorOnSurfaceVariant,
                a.resources.getQuantityString(R.plurals.access_group_apps, holders.size, groupLabel(g), holders.size), names)
            row.setOnClickListener { showHolders(groupLabel(g), holders) }
            accessCol.addView(row)
        }
        if (shown == 0) accessCol.addView(a.prose(a.getString(R.string.access_none)))
        accessCol.addView(a.section(a.getString(R.string.access_unused_title)))
        val unusedBox = a.column()
        accessCol.addView(unusedBox)
        val sampler = app.ghostwall.monitor.SystemSampler(a)
        if (!sampler.hasUsageAccess()) {
            unusedBox.addView(a.prose(a.getString(R.string.access_unused_needs_usage)))
            unusedBox.addView(a.buttonRow(a.button(a.getString(R.string.access_grant_usage), TONAL) {
                a.openSettings(android.provider.Settings.ACTION_USAGE_ACCESS_SETTINGS)
            }))
            return
        }
        unusedBox.addView(a.prose(a.getString(R.string.status_checking)))
        Bg.run({ UnusedApps.find(user.filter { !it.facts.isSystem }.map { it.facts }, sampler.lastUsed(), System.currentTimeMillis()) }) { r ->
            unusedBox.removeAllViews()
            val unused = r.getOrNull().orEmpty()
            if (unused.isEmpty()) { unusedBox.addView(a.prose(a.getString(R.string.access_unused_none, UnusedApps.UNUSED_DAYS))); return@run }
            unusedBox.addView(a.prose(a.getString(R.string.access_unused_hint, UnusedApps.UNUSED_DAYS)))
            unused.forEach { (f, groups) ->
                unusedBox.addView(a.infoRow(R.drawable.ic_warning, M.attr.colorTertiary, f.label,
                    groups.joinToString(", ") { groupLabel(it) }, a.getString(R.string.apps_app_info)) {
                    a.openSettings(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS, f.packageName)
                })
            }
        }
    }

    private fun showHolders(title: String, holders: List<Assessment>) {
        val sheet = BottomSheetDialog(a)
        val (sv, c) = a.scrollColumn()
        c.setPadding(0, a.dp(8), 0, a.dp(24))
        c.addView(a.text(title, M.attr.textAppearanceTitleLarge).apply { setPadding(a.dp(16), a.dp(8), a.dp(16), a.dp(4)) })
        c.addView(a.prose(a.getString(R.string.access_sheet_hint)))
        holders.sortedBy { it.facts.label.lowercase() }.forEach { x ->
            c.addView(a.infoRow(R.drawable.ic_apps, M.attr.colorOnSurfaceVariant, x.facts.label, x.facts.packageName,
                a.getString(R.string.apps_app_info)) {
                a.openSettings(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS, x.facts.packageName)
            })
        }
        sheet.setContentView(sv)
        sheet.show()
    }

    private fun show(items: List<Assessment>, emptyText: String) {
        adapter.items = items
        adapter.notifyDataSetChanged()
        empty.text = emptyText
        empty.visibility = if (items.isEmpty() && emptyText.isNotEmpty()) View.VISIBLE else View.GONE
    }

    private fun scan() {
        if (scanning) return
        scanning = true
        scanBtn.isEnabled = false
        progress.visibility = View.VISIBLE
        progress.progress = 0
        summary.text = a.getString(R.string.apps_scanning)
        Bg.run({
            AppScanner(a).scanAll(AppScanner.loadHashes(a)) { done, total ->
                Bg.main.post { progress.max = total; progress.setProgressCompat(done, true); detail.text = a.getString(R.string.apps_progress, done, total) }
            }
        }) { r ->
            scanning = false
            scanBtn.isEnabled = true
            progress.visibility = View.GONE
            r.onSuccess { Store.scan = it; Store.scanAt = System.currentTimeMillis() }
                .onFailure { a.snack(a.getString(R.string.apps_scan_failed, it.message)) }
            render()
        }
    }

    private fun importHashes() = a.pickFile { uri ->
        Bg.run({
            a.contentResolver.openInputStream(uri)!!.bufferedReader().useLines { AppScanner.importHashes(a, it) }
        }) { r ->
            r.onSuccess { a.snack(a.getString(R.string.apps_imported, "%,d".format(it))) }
                .onFailure { a.snack(a.getString(R.string.apps_import_failed, it.message)) }
            render()
        }
    }

    private fun openDetail(x: Assessment) {
        val f = x.facts
        val sheet = BottomSheetDialog(a)
        val (sv, col) = a.scrollColumn()
        col.setPadding(0, a.dp(8), 0, a.dp(24))
        col.addView(a.text(f.label, M.attr.textAppearanceTitleLarge).apply { setPadding(a.dp(16), a.dp(8), a.dp(16), 0) })
        col.addView(a.styled(f.packageName, R.style.TextAppearance_Gw_DataSmall).apply { setPadding(a.dp(16), a.dp(2), a.dp(16), a.dp(8)) })
        val p = a.panel()
        p.addView(a.kv(a.getString(R.string.apps_key_verdict), a.getString(R.string.apps_verdict_value, x.verdict.name.lowercase(), x.score), levelColorAttr(verdictLevel(x.verdict))))
        p.addView(a.kv(a.getString(R.string.apps_key_installer), f.installer ?: a.getString(R.string.apps_installer_none), M.attr.colorOnSurface))
        p.addView(a.kv(a.getString(R.string.apps_key_type), a.getString(if (f.isSystem) R.string.apps_type_system else R.string.apps_type_user), M.attr.colorOnSurface))
        p.addView(a.kv(a.getString(R.string.apps_key_target), a.getString(R.string.apps_target_api, f.targetSdk), M.attr.colorOnSurface))
        col.addView(p)
        col.addView(a.section(a.getString(if (x.reasons.isEmpty()) R.string.apps_section_nothing else R.string.apps_section_why)))
        if (x.reasons.isEmpty()) col.addView(a.prose(a.getString(R.string.apps_no_risk)))
        x.reasons.forEach { r ->
            val lvl = if (r.weight >= 20) app.ghostwall.audit.Level.RISK else app.ghostwall.audit.Level.WARN
            col.addView(a.infoRow(levelIcon(lvl), levelColorAttr(lvl), r.title, r.detail))
        }
        val buttons = mutableListOf<View>(a.button(a.getString(R.string.apps_app_info), TONAL) {
            a.openSettings(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, f.packageName)
        })
        if (!f.isSystem) buttons += a.button(a.getString(R.string.apps_uninstall), OUTLINED) {
            runCatching { a.startActivity(Intent(Intent.ACTION_DELETE, Uri.parse("package:${f.packageName}"))) }
            sheet.dismiss()
        }
        col.addView(a.buttonRow(*buttons.toTypedArray()).apply { setPadding(a.dp(16), a.dp(16), a.dp(16), 0) })
        sheet.setContentView(sv)
        sheet.show()
    }

    private inner class Holder(val row: LinearLayout, val icon: ImageView, val label: TextView, val pkg: TextView, val tag: TextView) :
        RecyclerView.ViewHolder(row)

    private inner class Adapter : RecyclerView.Adapter<Holder>() {
        var items: List<Assessment> = emptyList()
        override fun getItemCount() = items.size

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
            val c = parent.context
            val row = LinearLayout(c).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                minimumHeight = c.dp(64)
                setPadding(c.dp(16), c.dp(8), c.dp(16), c.dp(8))
                layoutParams = RecyclerView.LayoutParams(MATCH, WRAP)
                isClickable = true; isFocusable = true
                val tv = android.util.TypedValue()
                c.theme.resolveAttribute(android.R.attr.selectableItemBackground, tv, true)
                foreground = androidx.appcompat.content.res.AppCompatResources.getDrawable(c, tv.resourceId)
            }
            val icon = ImageView(c).apply { importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO }
            row.addView(icon, LinearLayout.LayoutParams(c.dp(40), c.dp(40)))
            val col = c.column().apply { setPadding(c.dp(16), 0, c.dp(8), 0) }
            val label = c.text("", M.attr.textAppearanceTitleSmall).apply { maxLines = 1; ellipsize = android.text.TextUtils.TruncateAt.END }
            val pkg = c.styled("", R.style.TextAppearance_Gw_DataSmall).apply { maxLines = 1; ellipsize = android.text.TextUtils.TruncateAt.MIDDLE }
            col.addView(label); col.addView(pkg)
            row.addView(col, LinearLayout.LayoutParams(0, WRAP, 1f))
            val tag = c.text("", M.attr.textAppearanceLabelMedium)
            row.addView(tag)
            return Holder(row, icon, label, pkg, tag)
        }

        override fun onBindViewHolder(h: Holder, pos: Int) {
            val x = items[pos]
            h.label.text = x.facts.label
            h.pkg.text = x.facts.packageName
            val lvl = verdictLevel(x.verdict)
            h.tag.text = if (x.verdict == Verdict.OK) a.getString(R.string.apps_tag_ok) else a.getString(R.string.apps_tag_score, x.verdict.name.lowercase(), x.score)
            h.tag.setTextColor(h.row.attrColor(levelColorAttr(lvl)))
            h.row.contentDescription = a.getString(R.string.apps_row_desc, x.facts.label, x.verdict.name.lowercase())
            h.row.setOnClickListener { openDetail(x) }
            val pkg = x.facts.packageName
            h.icon.tag = pkg
            val cached = icons.get(pkg)
            if (cached != null) h.icon.setImageDrawable(cached) else {
                h.icon.setImageDrawable(null)
                Bg.run({ a.packageManager.getApplicationIcon(pkg) }) { r ->
                    r.getOrNull()?.let { d -> icons.put(pkg, d); if (h.icon.tag == pkg) h.icon.setImageDrawable(d) }
                }
            }
        }
    }
}
