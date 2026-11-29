package app.ghostwall.guard

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.os.Build
import android.os.UserManager

/**
 * Hardened mode: GrapheneOS-style controls on any Android phone, using Android's device-owner
 * role. Device owner is set once from a computer (`adb shell dpm set-device-owner ...`) and gives
 * Ghostwall phone-wide policy powers. Every control is opt-in and undone on exit. Ghostwall still
 * never locks or wipes the phone.
 */
object HardenedMode {
    enum class Control(val key: String, val minSdk: Int) {
        USB("usb", 31),                 // USB data off: charging only (GrapheneOS USB-C port control)
        NO_2G("no2g", 34),              // block 2G radio (GrapheneOS LTE-only idea)
        NO_UNKNOWN_SOURCES("unknown", 29), // no installs from unknown sources, phone-wide
        VPN_LOCKDOWN("vpn", 29),        // Shield always-on, no traffic without it
        AUTO_REBOOT("reboot", 29),      // reboot after hours locked (GrapheneOS auto-reboot)
        NO_UNINSTALL("uninstall", 29),  // Ghostwall can't be removed while active
    }

    /** Hours locked before an automatic reboot. GrapheneOS's default is 18 hours. */
    val REBOOT_HOURS = intArrayOf(8, 18, 36)

    private fun dpm(ctx: Context) = ctx.getSystemService(DevicePolicyManager::class.java)
    private fun admin(ctx: Context) = UnlockWatchAdmin.component(ctx)
    private fun prefs(ctx: Context) = ctx.createDeviceProtectedStorageContext().getSharedPreferences("hardened", Context.MODE_PRIVATE)

    fun isDeviceOwner(ctx: Context) = runCatching { dpm(ctx).isDeviceOwnerApp(ctx.packageName) }.getOrDefault(false)

    fun available(c: Control) = Build.VERSION.SDK_INT >= c.minSdk

    /** The one command that turns hardened mode on, for this build's package name. */
    fun setupCommand(ctx: Context) = "adb shell dpm set-device-owner ${ctx.packageName}/${UnlockWatchAdmin::class.java.name}"

    fun isOn(ctx: Context, c: Control): Boolean = isDeviceOwner(ctx) && runCatching {
        val d = dpm(ctx)
        when (c) {
            Control.USB -> Build.VERSION.SDK_INT >= 31 && !d.isUsbDataSignalingEnabled
            Control.NO_2G -> Build.VERSION.SDK_INT >= 34 && d.getUserRestrictions(admin(ctx)).getBoolean(UserManager.DISALLOW_CELLULAR_2G)
            Control.NO_UNKNOWN_SOURCES -> d.getUserRestrictions(admin(ctx)).getBoolean(UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES_GLOBALLY)
            Control.VPN_LOCKDOWN -> d.getAlwaysOnVpnPackage(admin(ctx)) == ctx.packageName
            Control.AUTO_REBOOT -> prefs(ctx).getInt("rebootHours", 0) > 0
            Control.NO_UNINSTALL -> d.isUninstallBlocked(admin(ctx), ctx.packageName)
        }
    }.getOrDefault(false)

    /** Turns a control on or off. Throws with a readable message if Android refuses. */
    fun set(ctx: Context, c: Control, on: Boolean) {
        check(isDeviceOwner(ctx)) { "Hardened mode is not set up" }
        val d = dpm(ctx)
        val a = admin(ctx)
        when (c) {
            Control.USB -> {
                if (Build.VERSION.SDK_INT < 31 || !d.canUsbDataSignalingBeDisabled()) error("This phone can't switch off USB data")
                d.setUsbDataSignalingEnabled(!on)
            }
            Control.NO_2G -> if (on) d.addUserRestriction(a, UserManager.DISALLOW_CELLULAR_2G) else d.clearUserRestriction(a, UserManager.DISALLOW_CELLULAR_2G)
            Control.NO_UNKNOWN_SOURCES -> if (on) d.addUserRestriction(a, UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES_GLOBALLY)
                else d.clearUserRestriction(a, UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES_GLOBALLY)
            Control.VPN_LOCKDOWN -> d.setAlwaysOnVpnPackage(a, if (on) ctx.packageName else null, on)
            Control.AUTO_REBOOT -> prefs(ctx).edit().putInt("rebootHours", if (on) 18 else 0).apply()
            Control.NO_UNINSTALL -> d.setUninstallBlocked(a, ctx.packageName, on)
        }
    }

    fun rebootHours(ctx: Context) = prefs(ctx).getInt("rebootHours", 0)
    fun setRebootHours(ctx: Context, h: Int) = prefs(ctx).edit().putInt("rebootHours", h).apply()

    /** Undo every control, then give up the device-owner role. */
    @Suppress("DEPRECATION")
    fun leave(ctx: Context) {
        if (!isDeviceOwner(ctx)) return
        for (c in Control.entries) if (available(c)) runCatching { set(ctx, c, false) }
        dpm(ctx).clearDeviceOwnerApp(ctx.packageName)
    }

    /**
     * Called by the 15-minute job. Reboots when the phone has stayed locked for the chosen number
     * of hours, which puts data back "at rest" (encryption keys dropped until the PIN is entered)
     * and clears anything hiding in memory. Needs Usage access to know how long it has been locked;
     * without it, it does nothing rather than guess.
     */
    fun maybeReboot(ctx: Context): Boolean {
        val hours = rebootHours(ctx)
        if (hours <= 0 || !isDeviceOwner(ctx)) return false
        if (!ctx.getSystemService(KeyguardManager::class.java).isDeviceLocked) return false
        val lockedSince = lockedSince(ctx) ?: return false
        if (System.currentTimeMillis() - lockedSince < hours * 3_600_000L) return false
        dpm(ctx).reboot(admin(ctx))
        return true
    }

    /** When the lock screen last appeared without being dismissed since (usage events 17/18). */
    private fun lockedSince(ctx: Context): Long? = runCatching {
        val now = System.currentTimeMillis()
        val ev = ctx.getSystemService(UsageStatsManager::class.java).queryEvents(now - 7L * 24 * 3_600_000, now)
        val e = UsageEvents.Event()
        var shown: Long? = null
        while (ev.hasNextEvent()) {
            ev.getNextEvent(e)
            when (e.eventType) {
                17 -> shown = e.timeStamp      // KEYGUARD_SHOWN
                18 -> shown = null             // KEYGUARD_HIDDEN
            }
        }
        shown
    }.getOrNull()
}
