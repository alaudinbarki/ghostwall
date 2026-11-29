package app.ghostwall.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.widget.LinearLayout
import app.ghostwall.Bg
import app.ghostwall.MainActivity
import app.ghostwall.R
import app.ghostwall.guard.HardenedMode
import app.ghostwall.guard.HardenedMode.Control
import app.ghostwall.monitor.SystemSampler
import app.ghostwall.shield.ShieldStats
import com.google.android.material.chip.Chip
import com.google.android.material.chip.ChipGroup
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.R as M

/** Status tab section for hardened mode (device-owner controls). */
class HardenedSection(private val a: MainActivity) {
    val view: LinearLayout = a.column()

    private fun title(c: Control) = a.getString(when (c) {
        Control.USB -> R.string.hard_usb
        Control.NO_2G -> R.string.hard_2g
        Control.NO_UNKNOWN_SOURCES -> R.string.hard_unknown
        Control.VPN_LOCKDOWN -> R.string.hard_vpn
        Control.AUTO_REBOOT -> R.string.hard_reboot
        Control.NO_UNINSTALL -> R.string.hard_uninstall
    })

    private fun detail(c: Control) = a.getString(when (c) {
        Control.USB -> R.string.hard_usb_detail
        Control.NO_2G -> R.string.hard_2g_detail
        Control.NO_UNKNOWN_SOURCES -> R.string.hard_unknown_detail
        Control.VPN_LOCKDOWN -> R.string.hard_vpn_detail
        Control.AUTO_REBOOT -> R.string.hard_reboot_detail
        Control.NO_UNINSTALL -> R.string.hard_uninstall_detail
    })

    fun render() {
        view.removeAllViews()
        if (!HardenedMode.isDeviceOwner(a)) { renderSetup(); return }
        view.addView(a.prose(a.getString(R.string.hard_on_intro)))
        for (c in Control.entries) {
            if (!HardenedMode.available(c)) continue
            val sw = MaterialSwitch(a).apply {
                text = title(c)
                setTextAppearance(a.attrStyle(M.attr.textAppearanceTitleSmall))
                minimumHeight = a.dp(56)
                setPadding(a.dp(16), 0, a.dp(16), 0)
                isChecked = HardenedMode.isOn(a, c)
                setOnCheckedChangeListener { b, on ->
                    if (c == Control.VPN_LOCKDOWN && on && !ShieldStats.running) {
                        b.isChecked = false; a.snack(a.getString(R.string.hard_vpn_needs_shield)); return@setOnCheckedChangeListener
                    }
                    if (c == Control.AUTO_REBOOT && on && !SystemSampler(a).hasUsageAccess()) {
                        b.isChecked = false; a.snack(a.getString(R.string.hard_reboot_needs_usage)); return@setOnCheckedChangeListener
                    }
                    runCatching { HardenedMode.set(a, c, on) }
                        .onSuccess { if (c == Control.AUTO_REBOOT) Bg.fire { app.ghostwall.watch.BackgroundWatch.schedule(a) }; render() }
                        .onFailure { b.isChecked = !on; a.snack(a.getString(R.string.hard_failed, it.message)) }
                }
            }
            view.addView(sw)
            view.addView(a.prose(detail(c)).apply { setPadding(a.dp(16), 0, a.dp(72), a.dp(8)) })
            if (c == Control.AUTO_REBOOT && HardenedMode.rebootHours(a) > 0) view.addView(rebootChips())
        }
        view.addView(a.buttonRow(a.button(a.getString(R.string.hard_leave), TEXT_BTN) {
            runCatching { HardenedMode.leave(a) }
                .onSuccess { a.snack(a.getString(R.string.hard_left)); render() }
                .onFailure { a.snack(a.getString(R.string.hard_failed, it.message)) }
        }))
    }

    private fun rebootChips() = ChipGroup(a).apply {
        isSingleSelection = true; isSelectionRequired = true
        setPadding(a.dp(16), 0, a.dp(16), a.dp(8))
        for (h in HardenedMode.REBOOT_HOURS) addView(Chip(a, null, M.attr.chipStyle).apply {
            text = a.getString(R.string.hard_reboot_hours, h)
            isCheckable = true; isCheckedIconVisible = false
            isChecked = HardenedMode.rebootHours(a) == h
            setOnCheckedChangeListener { _, on -> if (on) HardenedMode.setRebootHours(a, h) }
        })
    }

    private fun renderSetup() {
        view.addView(a.prose(a.getString(R.string.hard_setup_intro)))
        val cmd = HardenedMode.setupCommand(a)
        val p = a.panel()
        p.addView(a.styled(cmd, R.style.TextAppearance_Gw_Data).apply { setTextIsSelectable(true) })
        view.addView(p)
        view.addView(a.prose(a.getString(R.string.hard_setup_steps)))
        view.addView(a.buttonRow(a.button(a.getString(R.string.hard_copy), OUTLINED) {
            a.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("command", cmd))
            a.snack(a.getString(R.string.hard_copied))
        }))
    }

}
