package app.ghostwall.guard

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.UserHandle
import app.ghostwall.MainActivity
import app.ghostwall.Notifier
import app.ghostwall.R
import app.ghostwall.core.UnlockPolicy
import java.io.File
import java.text.DateFormat
import java.util.Date

/**
 * Brute-force detection. Uses only the `watch-login` device-admin policy, so Android tells
 * Ghostwall about each wrong PIN, pattern or password and each successful unlock. Ghostwall
 * holds no other admin power: it cannot lock, wipe or change anything.
 */
class UnlockWatchAdmin : DeviceAdminReceiver() {

    override fun onPasswordFailed(context: Context, intent: Intent, user: UserHandle) {
        val entries = UnlockLog.append(context, success = false)
        if (UnlockPolicy.shouldAlert(entries)) {
            val n = UnlockPolicy.failureStreak(entries)
            val time = DateFormat.getTimeInstance(DateFormat.SHORT).format(Date())
            Notifier.alert(context, Notifier.ID_UNLOCK, context.getString(R.string.unlock_wrong_title, n),
                context.getString(R.string.unlock_wrong_text, time), MainActivity.TAB_STATUS)
        }
    }

    override fun onPasswordSucceeded(context: Context, intent: Intent, user: UserHandle) {
        val before = UnlockPolicy.failureStreak(UnlockLog.read(context))
        UnlockLog.append(context, success = true)
        if (before > 0) {
            Notifier.alert(context, Notifier.ID_UNLOCK,
                if (before == 1) context.getString(R.string.unlock_before_one) else context.getString(R.string.unlock_before_many, before),
                context.getString(R.string.unlock_before_text), MainActivity.TAB_STATUS)
        }
    }

    override fun onDisableRequested(context: Context, intent: Intent): CharSequence =
        context.getString(R.string.unlock_disable_requested)

    companion object {
        fun component(ctx: Context) = ComponentName(ctx, UnlockWatchAdmin::class.java)

        fun isActive(ctx: Context) =
            ctx.getSystemService(DevicePolicyManager::class.java).isAdminActive(component(ctx))

        fun enableIntent(ctx: Context) = Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN)
            .putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, component(ctx))
            .putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                ctx.getString(R.string.unlock_admin_explanation))

        fun disable(ctx: Context) =
            ctx.getSystemService(DevicePolicyManager::class.java).removeActiveAdmin(component(ctx))
    }
}

/**
 * Last 200 unlock events as "epochMillis,1|0" lines. Kept in device-protected storage so the
 * watch also works right after a reboot, before the first unlock, when normal app storage is
 * still encrypted. That is exactly when a thief who restarted the phone would be guessing.
 */
object UnlockLog {
    private const val KEEP = 200
    private fun file(ctx: Context) = File(ctx.createDeviceProtectedStorageContext().noBackupFilesDir, "unlock.log")

    @Synchronized
    fun read(ctx: Context): List<Pair<Long, Boolean>> {
        val f = file(ctx)
        if (!f.isFile) return emptyList()
        return f.readLines().mapNotNull { line ->
            val c = line.indexOf(',')
            val t = line.substring(0, c.coerceAtLeast(0)).toLongOrNull() ?: return@mapNotNull null
            t to (line.getOrNull(c + 1) == '1')
        }
    }

    @Synchronized
    fun append(ctx: Context, success: Boolean): List<Pair<Long, Boolean>> {
        val all = (read(ctx) + (System.currentTimeMillis() to success)).takeLast(KEEP)
        file(ctx).writeText(all.joinToString("\n") { "${it.first},${if (it.second) 1 else 0}" })
        return all
    }

    @Synchronized
    fun clear(ctx: Context) { file(ctx).delete() }
}
