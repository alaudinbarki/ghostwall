package app.ghostwall.guard

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import android.provider.Settings
import android.provider.Telephony
import android.telecom.TelecomManager
import app.ghostwall.BuildConfig
import app.ghostwall.R
import app.ghostwall.audit.Check
import app.ghostwall.audit.Level
import app.ghostwall.core.KeyAttestation
import app.ghostwall.core.RiskEngine
import app.ghostwall.core.Tamper
import java.io.File
import java.security.MessageDigest

/**
 * Ghostwall checking itself, and the apps that see the most of what you do.
 *
 * Self-defense: is this the official, untouched Ghostwall, and is anything hooking into it or
 * debugging it right now? A repackaged "Ghostwall" with spyware inside, or Frida/Xposed attached to
 * the real one, would otherwise be invisible.
 *
 * Surveillance points: the keyboard sees every password you type, the SMS app sees login codes,
 * the phone app sees your calls. If any of these came from outside an app store, that is the
 * classic stalkerware setup.
 */
object SelfDefense {
    /** SHA-256 of Ghostwall's release signing certificate (also published in SECURITY.md). */
    private const val RELEASE_CERT = "9ef41c701c6ef16487eb02a971d2834241b5a6e84d451996008c446c0f8cf131"

    fun checks(ctx: Context, out: MutableList<Check>) {
        genuine(ctx, out)
        inspected(ctx, out)
        defaultApps(ctx, out)
    }

    @Suppress("DEPRECATION")
    private fun signingCert(ctx: Context): String? = runCatching {
        val pm = ctx.packageManager
        val sigs = if (Build.VERSION.SDK_INT >= 28)
            pm.getPackageInfo(ctx.packageName, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo?.apkContentsSigners
        else pm.getPackageInfo(ctx.packageName, PackageManager.GET_SIGNATURES).signatures
        sigs?.singleOrNull()?.let { KeyAttestation.hex(MessageDigest.getInstance("SHA-256").digest(it.toByteArray())) }
    }.getOrNull()

    private fun genuine(ctx: Context, out: MutableList<Check>) {
        if (BuildConfig.DEBUG) return // developer builds are signed with a local debug key
        out += if (signingCert(ctx) == RELEASE_CERT) Check(Level.OK, ctx.getString(R.string.self_genuine), ctx.getString(R.string.self_genuine_detail))
        else Check(Level.RISK, ctx.getString(R.string.self_fake), ctx.getString(R.string.self_fake_detail))
    }

    private fun inspected(ctx: Context, out: MutableList<Check>) {
        val tracer = runCatching { Tamper.tracerPid(File("/proc/self/status").readText()) }.getOrDefault(0)
        val hooks = runCatching { File("/proc/self/maps").useLines { Tamper.hooksIn(it) } }.getOrDefault(emptySet())
        val debugger = Debug.isDebuggerConnected() || tracer != 0
        out += when {
            hooks.isNotEmpty() -> Check(Level.RISK, ctx.getString(R.string.self_hooked), ctx.getString(R.string.self_hooked_detail, hooks.joinToString(", ")))
            debugger && !BuildConfig.DEBUG -> Check(Level.RISK, ctx.getString(R.string.self_debugged), ctx.getString(R.string.self_debugged_detail))
            else -> Check(Level.OK, ctx.getString(R.string.self_clean), ctx.getString(R.string.self_clean_detail))
        }
    }

    /** True for apps that came with the phone or from an app store. */
    private fun trusted(ctx: Context, pkg: String): Boolean = runCatching {
        val pm = ctx.packageManager
        val ai = pm.getApplicationInfo(pkg, 0)
        if (ai.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0) return true
        @Suppress("DEPRECATION")
        val installer = if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).installingPackageName else pm.getInstallerPackageName(pkg)
        installer in RiskEngine.TRUSTED_INSTALLERS
    }.getOrDefault(true) // unknown: don't cry wolf

    private fun label(ctx: Context, pkg: String) = runCatching {
        ctx.packageManager.getApplicationLabel(ctx.packageManager.getApplicationInfo(pkg, 0)).toString()
    }.getOrDefault(pkg)

    private fun defaultApps(ctx: Context, out: MutableList<Check>) {
        val keyboard = runCatching {
            Settings.Secure.getString(ctx.contentResolver, Settings.Secure.DEFAULT_INPUT_METHOD)?.substringBefore('/')
        }.getOrNull()
        val sms = runCatching { Telephony.Sms.getDefaultSmsPackage(ctx) }.getOrNull()
        val dialer = runCatching { ctx.getSystemService(TelecomManager::class.java)?.defaultDialerPackage }.getOrNull()
        val risky = listOfNotNull(
            keyboard?.takeIf { !trusted(ctx, it) }?.let { R.string.self_kbd to it },
            sms?.takeIf { !trusted(ctx, it) }?.let { R.string.self_sms to it },
            dialer?.takeIf { !trusted(ctx, it) }?.let { R.string.self_dialer to it },
        )
        if (risky.isEmpty()) {
            if (keyboard != null) out += Check(Level.OK, ctx.getString(R.string.self_defaults_ok), ctx.getString(R.string.self_defaults_ok_detail))
            return
        }
        for ((what, pkg) in risky) out += Check(Level.RISK, ctx.getString(what, label(ctx, pkg)), ctx.getString(R.string.self_default_detail),
            if (what == R.string.self_kbd) Settings.ACTION_INPUT_METHOD_SETTINGS else Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS)
    }
}
