package app.ghostwall

import android.Manifest
import android.app.Application
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import app.ghostwall.audit.Check
import app.ghostwall.core.Assessment
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

class GhostwallApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Notifier.createChannels(this)
    }
}

/** Two low-priority worker threads for the whole app; nothing else spawns threads except the Shield. */
object Bg {
    private val io: ExecutorService = Executors.newFixedThreadPool(2) { r ->
        Thread(r, "gw-bg").apply { isDaemon = true; priority = Thread.NORM_PRIORITY - 1 }
    }
    val main = Handler(Looper.getMainLooper())

    fun <T> run(work: () -> T, done: (Result<T>) -> Unit) {
        io.execute {
            val r = runCatching(work)
            main.post { done(r) }
        }
    }

    fun fire(work: () -> Unit) = io.execute { runCatching(work) }
}

/** In-memory results shared by the tabs. Gone when the process dies; nothing is persisted. */
object Store {
    @Volatile var scan: List<Assessment>? = null
    @Volatile var scanAt: Long = 0
    @Volatile var checks: List<Check>? = null
    /** When [checks] was computed. The audit is skipped while it is fresh (settings rarely change). */
    @Volatile var checksAt: Long = 0
    const val CHECKS_FRESH_MS = 2 * 60_000L
}

class Prefs(ctx: Context) {
    private val p = ctx.applicationContext.getSharedPreferences("gw", Context.MODE_PRIVATE)

    var shieldWanted: Boolean
        get() = p.getBoolean("shield", false)
        set(v) = p.edit().putBoolean("shield", v).apply()

    /** "quad9" or "cloudflare". */
    var upstream: String
        get() = p.getString("upstream", "quad9") ?: "quad9"
        set(v) = p.edit().putString("upstream", v).apply()

    var allowlist: Set<String>
        get() = p.getStringSet("allow", emptySet())!!.toSet()
        set(v) = p.edit().putStringSet("allow", v).apply()

    var changedPackagesSeq: Int
        get() = p.getInt("seq", 0)
        set(v) = p.edit().putInt("seq", v).apply()

    /** Off by default: Ghostwall's screens hold sensitive data (lookups, apps, unlock log). */
    var allowScreenshots: Boolean
        get() = p.getBoolean("shots", false)
        set(v) = p.edit().putBoolean("shots", v).apply()

    /** Apps cut off from the internet by the Shield (package names). */
    var blockedApps: Set<String>
        get() = p.getStringSet("blockedApps", emptySet())!!.toSet()
        set(v) = p.edit().putStringSet("blockedApps", v).apply()

    /** Send allowed lookups over HTTPS (DNS-over-HTTPS) so the network can't read them. */
    var encryptedDns: Boolean
        get() = p.getBoolean("doh", true)
        set(v) = p.edit().putBoolean("doh", v).apply()
}

object Notifier {
    private const val ALERTS = "alerts"
    private const val SHIELD = "shield"
    const val ID_SHIELD = 1
    const val ID_UNLOCK = 2
    private const val ID_APP_BASE = 1000

    fun createChannels(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(ALERTS, ctx.getString(R.string.notif_channel_alerts), NotificationManager.IMPORTANCE_HIGH)
            .apply { description = ctx.getString(R.string.notif_channel_alerts_desc) })
        nm.createNotificationChannel(NotificationChannel(SHIELD, ctx.getString(R.string.notif_channel_shield), NotificationManager.IMPORTANCE_MIN)
            .apply { description = ctx.getString(R.string.notif_channel_shield_desc); setShowBadge(false) })
    }

    private fun openApp(ctx: Context, tab: Int) = PendingIntent.getActivity(
        ctx, tab, Intent(ctx, MainActivity::class.java).putExtra(MainActivity.EXTRA_TAB, tab)
            // Make Android deliver the tab even when Ghostwall is already open.
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    fun canPost(ctx: Context) = Build.VERSION.SDK_INT < 33 ||
        ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    fun alert(ctx: Context, id: Int, title: String, text: String, tab: Int) {
        if (!canPost(ctx)) return
        val n = NotificationCompat.Builder(ctx, ALERTS)
            .setSmallIcon(R.drawable.ic_gpp_bad)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(
                NotificationCompat.Builder(ctx, ALERTS).setSmallIcon(R.drawable.ic_gpp_bad)
                    .setContentTitle(ctx.getString(R.string.notif_public_title)).build()
            )
            .setContentIntent(openApp(ctx, tab))
            .setAutoCancel(true)
            .build()
        ctx.getSystemService(NotificationManager::class.java).notify(id, n)
    }

    fun appAlert(ctx: Context, pkg: String, title: String, text: String) =
        alert(ctx, ID_APP_BASE + (pkg.hashCode() and 0xFFFF), title, text, MainActivity.TAB_APPS)

    fun shield(ctx: Context, stop: PendingIntent): Notification =
        NotificationCompat.Builder(ctx, SHIELD)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(ctx.getString(R.string.notif_shield_title))
            .setContentText(ctx.getString(R.string.notif_shield_text))
            .setOngoing(true)
            .setSilent(true)
            .setContentIntent(openApp(ctx, MainActivity.TAB_SHIELD))
            .addAction(0, ctx.getString(R.string.notif_shield_off), stop)
            .build()
}
