package app.ghostwall.audit

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import app.ghostwall.R
import app.ghostwall.core.Fmt
import app.ghostwall.scan.AppScanner
import app.ghostwall.shield.ShieldStats
import java.io.File
import java.security.KeyStore
import java.util.Calendar

enum class Level { OK, INFO, WARN, RISK }

data class Check(val level: Level, val title: String, val detail: String, val settingsAction: String? = null)

/**
 * Whole-phone checks for the ways people actually get compromised: no lock screen, stale
 * patches, open debugging, unlocked bootloader, interception certificates, and apps holding
 * accessibility, notification or admin access. Reads settings only; changes nothing.
 */
object DeviceAuditor {

    fun run(ctx: Context): List<Check> {
        val out = ArrayList<Check>(16)
        app.ghostwall.guard.SelfDefense.checks(ctx, out)
        lockScreen(ctx, out)
        patch(ctx, out)
        // Hardware attestation can't be faked by the OS; fall back to getprop only without it.
        if (!HardwareAttestation.check(ctx, out)) bootloader(ctx, out)
        debugging(ctx, out)
        root(ctx, out)
        userCerts(ctx, out)
        encryption(ctx, out)
        accessibility(ctx, out)
        notificationAccess(ctx, out)
        admins(ctx, out)
        lockScreenPrivacy(ctx, out)
        otherVpn(ctx, out)
        Hardening.checks(ctx, out)
        out.sortByDescending { it.level.ordinal }
        return out
    }

    private fun lockScreen(ctx: Context, out: MutableList<Check>) {
        out += if (ctx.getSystemService(KeyguardManager::class.java).isDeviceSecure)
            Check(Level.OK, ctx.getString(R.string.audit_lock_set), ctx.getString(R.string.audit_lock_set_detail))
        else Check(Level.RISK, ctx.getString(R.string.audit_lock_none),
            ctx.getString(R.string.audit_lock_none_detail),
            Settings.ACTION_SECURITY_SETTINGS)
    }

    private fun patch(ctx: Context, out: MutableList<Check>) {
        val p = Build.VERSION.SECURITY_PATCH
        val now = Calendar.getInstance()
        val months = Fmt.monthsSince(p, now.get(Calendar.YEAR), now.get(Calendar.MONTH) + 1)
        out += when {
            months == null -> Check(Level.INFO, ctx.getString(R.string.audit_patch_unknown), ctx.getString(R.string.audit_patch_unknown_detail))
            months > 12 -> Check(Level.RISK, ctx.getString(R.string.audit_patch_old, months),
                ctx.getString(R.string.audit_patch_risk_detail, p),
                Settings.ACTION_DEVICE_INFO_SETTINGS)
            months > 3 -> Check(Level.WARN, ctx.getString(R.string.audit_patch_old, months),
                ctx.getString(R.string.audit_patch_warn_detail, p), Settings.ACTION_DEVICE_INFO_SETTINGS)
            else -> Check(Level.OK, ctx.getString(R.string.audit_patch_ok), ctx.getString(R.string.audit_patch_ok_detail, p))
        }
        if (Build.VERSION.SDK_INT < 31) out += Check(Level.WARN, ctx.getString(R.string.audit_android_old, Build.VERSION.RELEASE),
            ctx.getString(R.string.audit_android_old_detail))
    }

    /** `getprop` is a plain shell command; no hidden API needed. */
    private fun prop(name: String): String? = runCatching {
        val p = ProcessBuilder("getprop", name).redirectErrorStream(true).start()
        p.inputStream.bufferedReader().use { it.readLine()?.trim() }.also { p.waitFor() }
    }.getOrNull()?.takeIf { it.isNotEmpty() }

    private fun bootloader(ctx: Context, out: MutableList<Check>) {
        when (prop("ro.boot.verifiedbootstate")) {
            "green" -> out += Check(Level.OK, ctx.getString(R.string.audit_boot_green), ctx.getString(R.string.audit_boot_green_detail))
            "yellow" -> out += Check(Level.OK, ctx.getString(R.string.audit_boot_yellow),
                ctx.getString(R.string.audit_boot_yellow_detail))
            "orange" -> out += Check(Level.RISK, ctx.getString(R.string.audit_boot_orange),
                ctx.getString(R.string.audit_boot_orange_detail))
            "red" -> out += Check(Level.RISK, ctx.getString(R.string.audit_boot_red), ctx.getString(R.string.audit_boot_red_detail))
            else -> {}
        }
    }

    private fun global(ctx: Context, key: String): Int? =
        runCatching { Settings.Global.getInt(ctx.contentResolver, key) }.getOrNull()

    private fun debugging(ctx: Context, out: MutableList<Check>) {
        val adb = global(ctx, Settings.Global.ADB_ENABLED) == 1
        val wifiAdb = global(ctx, "adb_wifi_enabled") == 1
        val dev = global(ctx, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED) == 1
        when {
            wifiAdb -> out += Check(Level.RISK, ctx.getString(R.string.audit_debug_wifi),
                ctx.getString(R.string.audit_debug_wifi_detail),
                Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)
            adb -> out += Check(Level.WARN, ctx.getString(R.string.audit_debug_usb),
                ctx.getString(R.string.audit_debug_usb_detail),
                Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)
            dev -> out += Check(Level.INFO, ctx.getString(R.string.audit_debug_dev), ctx.getString(R.string.audit_debug_dev_detail),
                Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)
            else -> out += Check(Level.OK, ctx.getString(R.string.audit_debug_off), ctx.getString(R.string.audit_debug_off_detail))
        }
    }

    private val SU_PATHS = listOf(
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
        "/data/local/xbin/su", "/data/local/bin/su", "/system/app/Superuser.apk",
    )
    private val ROOT_APPS = listOf("com.topjohnwu.magisk", "eu.chainfire.supersu", "me.weishu.kernelsu", "io.github.huskydg.magisk")

    private fun root(ctx: Context, out: MutableList<Check>) {
        val signs = ArrayList<String>()
        SU_PATHS.filter { File(it).exists() }.forEach { signs += it }
        ROOT_APPS.filter { installed(ctx, it) }.forEach { signs += it }
        if (Build.TAGS?.contains("test-keys") == true) signs += ctx.getString(R.string.audit_root_testkeys)
        out += if (signs.isEmpty()) Check(Level.OK, ctx.getString(R.string.audit_root_none), ctx.getString(R.string.audit_root_none_detail))
        else Check(Level.RISK, ctx.getString(R.string.audit_root_found),
            ctx.getString(R.string.audit_root_found_detail, signs.joinToString(", ")))
    }

    private fun installed(ctx: Context, pkg: String) =
        runCatching { ctx.packageManager.getPackageInfo(pkg, 0); true }.getOrDefault(false)

    private fun userCerts(ctx: Context, out: MutableList<Check>) {
        val n = runCatching {
            val ks = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
            ks.aliases().toList().count { it.startsWith("user:") }
        }.getOrNull() ?: return
        out += if (n == 0) Check(Level.OK, ctx.getString(R.string.audit_certs_none), ctx.getString(R.string.audit_certs_none_detail))
        else Check(Level.RISK, ctx.getString(if (n > 1) R.string.audit_certs_many else R.string.audit_certs_one, n),
            ctx.getString(R.string.audit_certs_detail),
            Settings.ACTION_SECURITY_SETTINGS)
    }

    @Suppress("DEPRECATION")
    private fun encryption(ctx: Context, out: MutableList<Check>) {
        when (ctx.getSystemService(DevicePolicyManager::class.java).storageEncryptionStatus) {
            DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE, DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER ->
                out += Check(Level.OK, ctx.getString(R.string.audit_enc_ok), ctx.getString(R.string.audit_enc_ok_detail))
            DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_DEFAULT_KEY ->
                out += Check(Level.WARN, ctx.getString(R.string.audit_enc_default), ctx.getString(R.string.audit_enc_default_detail),
                    Settings.ACTION_SECURITY_SETTINGS)
            DevicePolicyManager.ENCRYPTION_STATUS_INACTIVE ->
                out += Check(Level.RISK, ctx.getString(R.string.audit_enc_none), ctx.getString(R.string.audit_enc_none_detail),
                    Settings.ACTION_SECURITY_SETTINGS)
            else -> {}
        }
    }

    private fun isSystem(ctx: Context, pkg: String) = runCatching {
        ctx.packageManager.getApplicationInfo(pkg, 0).flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0
    }.getOrDefault(false)

    /** Built-in system apps holding a power are expected; only third-party holders earn a warning. */
    private fun holders(ctx: Context, pkgs: Collection<String>): Pair<Level, List<String>> {
        val list = pkgs.filter { it != ctx.packageName }.distinct()
        val level = if (list.any { !isSystem(ctx, it) }) Level.WARN else Level.INFO
        return level to list.map { label(ctx, it) }
    }

    private fun label(ctx: Context, pkg: String) = runCatching {
        ctx.packageManager.getApplicationLabel(ctx.packageManager.getApplicationInfo(pkg, 0)).toString()
    }.getOrDefault(pkg)

    private fun accessibility(ctx: Context, out: MutableList<Check>) {
        val (lvl, names) = holders(ctx, ctx.getSystemService(AccessibilityManager::class.java)
            .getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .mapNotNull { it.resolveInfo?.serviceInfo?.packageName })
        out += if (names.isEmpty()) Check(Level.OK, ctx.getString(R.string.audit_a11y_none), ctx.getString(R.string.audit_a11y_none_detail))
        else Check(lvl, ctx.getString(R.string.audit_a11y_some, names.joinToString(", ")),
            ctx.getString(R.string.audit_a11y_some_detail),
            Settings.ACTION_ACCESSIBILITY_SETTINGS)
    }

    private fun notificationAccess(ctx: Context, out: MutableList<Check>) {
        val pkgs = AppScanner.enabledNotificationListeners(ctx) ?: return
        val (lvl, names) = holders(ctx, pkgs)
        out += if (names.isEmpty()) Check(Level.OK, ctx.getString(R.string.audit_notifs_none), ctx.getString(R.string.audit_notifs_none_detail))
        else Check(lvl, ctx.getString(R.string.audit_notifs_some, names.joinToString(", ")),
            ctx.getString(R.string.audit_notifs_some_detail),
            Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)
    }

    private fun admins(ctx: Context, out: MutableList<Check>) {
        val (lvl, names) = holders(ctx, ctx.getSystemService(DevicePolicyManager::class.java).activeAdmins.orEmpty().map { it.packageName })
        if (names.isNotEmpty()) out += Check(lvl, ctx.getString(R.string.audit_admin, names.joinToString(", ")),
            ctx.getString(R.string.audit_admin_detail),
            Settings.ACTION_SECURITY_SETTINGS)
    }

    /** GrapheneOS-style hardening: a locked phone should not show message contents or codes. */
    private fun lockScreenPrivacy(ctx: Context, out: MutableList<Check>) {
        val cr = ctx.contentResolver
        val show = runCatching { Settings.Secure.getInt(cr, "lock_screen_show_notifications") }.getOrNull() ?: return
        val private = runCatching { Settings.Secure.getInt(cr, "lock_screen_allow_private_notifications") }.getOrNull() ?: return
        out += if (show == 1 && private == 1) Check(Level.WARN, ctx.getString(R.string.audit_lockpriv_shows),
            ctx.getString(R.string.audit_lockpriv_shows_detail),
            Settings.ACTION_SETTINGS)
        else Check(Level.OK, ctx.getString(R.string.audit_lockpriv_hides), ctx.getString(R.string.audit_lockpriv_hides_detail))
    }

    private fun otherVpn(ctx: Context, out: MutableList<Check>) {
        if (ShieldStats.running) return
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        val vpn = cm.activeNetwork?.let { cm.getNetworkCapabilities(it) }?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        if (vpn) out += Check(Level.INFO, ctx.getString(R.string.audit_vpn_other),
            ctx.getString(R.string.audit_vpn_other_detail), Settings.ACTION_VPN_SETTINGS)
    }
}
