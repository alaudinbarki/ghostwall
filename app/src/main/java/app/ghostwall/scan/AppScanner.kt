package app.ghostwall.scan

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import app.ghostwall.core.AppFacts
import app.ghostwall.core.Assessment
import app.ghostwall.core.HashIndex
import app.ghostwall.core.KeyAttestation
import app.ghostwall.core.LongList
import app.ghostwall.core.RiskEngine
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest

/**
 * Collects [AppFacts] for installed apps and scores them. Everything runs on the phone;
 * no app list, hash or name ever leaves it.
 */
class AppScanner(private val ctx: Context) {
    private val pm = ctx.packageManager
    private val buffer = ByteArray(64 * 1024)

    private class Context2(
        val launcher: Set<String>,
        val a11y: Set<String>,
        val listeners: Set<String>?,
        val admins: Set<String>,
        val hashes: HashIndex,
        val stalkerware: app.ghostwall.core.StalkerwareIndex,
    )

    private fun snapshot(hashes: HashIndex): Context2 {
        val launcher = queryLauncher()
        val a11y = ctx.getSystemService(AccessibilityManager::class.java)
            .getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .mapNotNull { it.resolveInfo?.serviceInfo?.packageName }.toSet()
        val admins = ctx.getSystemService(DevicePolicyManager::class.java).activeAdmins
            ?.map { it.packageName }?.toSet().orEmpty()
        return Context2(launcher, a11y, enabledNotificationListeners(ctx), admins, hashes, stalkerwareIndex(ctx))
    }

    private fun queryLauncher(): Set<String> {
        val i = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        return pm.queryIntentActivities(i, 0).map { it.activityInfo.packageName }.toSet()
    }

    fun scanAll(hashes: HashIndex, progress: (Int, Int) -> Unit): List<Assessment> {
        val c = snapshot(hashes)
        val pkgs = installed()
        val out = ArrayList<Assessment>(pkgs.size)
        pkgs.forEachIndexed { i, pi ->
            if (pi.packageName != ctx.packageName) factsFor(pi, c)?.let { out += RiskEngine.assess(it) }
            if (i % 8 == 0 || i == pkgs.lastIndex) progress(i + 1, pkgs.size)
        }
        out.sortWith(compareByDescending<Assessment> { it.score }.thenBy { it.facts.label.lowercase() })
        return out
    }

    fun scanOne(pkg: String, hashes: HashIndex): Assessment? {
        val pi = runCatching { packageInfo(pkg) }.getOrNull() ?: return null
        return factsFor(pi, snapshot(hashes))?.let(RiskEngine::assess)
    }

    /** Packages installed or updated since [seq]; returns (names, newSeq). Cheap: no full scan. */
    fun changedSince(seq: Int): Pair<List<String>, Int> {
        val changed = pm.getChangedPackages(seq) ?: return emptyList<String>() to seq
        return changed.packageNames to changed.sequenceNumber
    }

    @Suppress("DEPRECATION")
    private fun installed(): List<PackageInfo> =
        if (Build.VERSION.SDK_INT >= 33) pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(FLAGS.toLong()))
        else pm.getInstalledPackages(FLAGS)

    @Suppress("DEPRECATION")
    private fun packageInfo(pkg: String): PackageInfo =
        if (Build.VERSION.SDK_INT >= 33) pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(FLAGS.toLong()))
        else pm.getPackageInfo(pkg, FLAGS)

    private fun factsFor(pi: PackageInfo, c: Context2): AppFacts? {
        val ai = pi.applicationInfo ?: return null
        val system = ai.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        val req = pi.requestedPermissions.orEmpty()
        val flags = pi.requestedPermissionsFlags
        val granted = HashSet<String>(req.size)
        for (i in req.indices) {
            val isGranted = flags != null && flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0
            val op = SPECIAL[req[i]]
            // Overlay and install-other-apps are special-access toggles stored as app ops, not
            // as grants: ask AppOps for the real state. If Android won't say, asking is the signal.
            if (if (op == null) isGranted else specialAllowed(op, ai.uid, pi.packageName, isGranted)) granted += req[i]
        }
        val hashMatch = c.hashes.size > 0 && !system && sha256Prefix(ai.sourceDir)?.let { it in c.hashes } == true
        return AppFacts(
            packageName = pi.packageName,
            label = ai.loadLabel(pm).toString(),
            isSystem = system,
            installer = installerOf(pi.packageName),
            targetSdk = ai.targetSdkVersion,
            grantedPermissions = granted,
            hasLauncherIcon = pi.packageName in c.launcher,
            isDebuggable = ai.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
            accessibilityEnabled = pi.packageName in c.a11y,
            deviceAdminActive = pi.packageName in c.admins,
            notificationListenerEnabled = c.listeners?.contains(pi.packageName) == true,
            knownMalwareHash = hashMatch,
            stalkerware = c.stalkerware.match(pi.packageName, certSha1s(pi)),
        )
    }

    @Suppress("DEPRECATION")
    private fun installerOf(pkg: String): String? = runCatching {
        if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).installingPackageName
        else pm.getInstallerPackageName(pkg)
    }.getOrNull()

    private fun sha256Prefix(path: String?): Long? {
        if (path == null) return null
        return runCatching {
            val md = MessageDigest.getInstance("SHA-256")
            FileInputStream(path).use { s ->
                while (true) { val n = s.read(buffer); if (n < 0) break; md.update(buffer, 0, n) }
            }
            HashIndex.sha256Prefix(md.digest())
        }.getOrNull()
    }

    /** SHA-1 of each signing certificate (uppercase hex), the form stalkerware indicators use. */
    @Suppress("DEPRECATION")
    private fun certSha1s(pi: PackageInfo): List<String> {
        val sigs = if (Build.VERSION.SDK_INT >= 28) pi.signingInfo?.let {
            if (it.hasMultipleSigners()) it.apkContentsSigners else it.signingCertificateHistory
        } else pi.signatures
        if (sigs == null) return emptyList()
        val md = MessageDigest.getInstance("SHA-1")
        return sigs.map { KeyAttestation.hex(md.digest(it.toByteArray())).uppercase() }
    }

    private val ops by lazy { ctx.getSystemService(android.app.AppOpsManager::class.java) }

    @Suppress("DEPRECATION")
    private fun specialAllowed(op: String, uid: Int, pkg: String, grantedFlag: Boolean): Boolean = runCatching {
        val mode = if (Build.VERSION.SDK_INT >= 29) ops.unsafeCheckOpNoThrow(op, uid, pkg) else ops.checkOpNoThrow(op, uid, pkg)
        mode == android.app.AppOpsManager.MODE_ALLOWED || (mode == android.app.AppOpsManager.MODE_DEFAULT && grantedFlag)
    }.getOrDefault(true)

    companion object {
        @Suppress("DEPRECATION")
        private val FLAGS = PackageManager.GET_PERMISSIONS or
            (if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES)

        @Volatile private var stalkerIdx: app.ghostwall.core.StalkerwareIndex? = null

        /** Bundled stalkerware indicators, parsed once per process (~35 KB of text). */
        fun stalkerwareIndex(ctx: Context): app.ghostwall.core.StalkerwareIndex = stalkerIdx ?: synchronized(this) {
            stalkerIdx ?: runCatching {
                ctx.assets.open("stalkerware.txt").bufferedReader().use { app.ghostwall.core.StalkerwareIndex.parse(it.readText()) }
            }.getOrDefault(app.ghostwall.core.StalkerwareIndex.EMPTY).also { stalkerIdx = it }
        }

        /** Special-access permissions and the app op that really controls each. */
        private val SPECIAL = mapOf(
            "android.permission.SYSTEM_ALERT_WINDOW" to "android:system_alert_window",
            "android.permission.REQUEST_INSTALL_PACKAGES" to "android:request_install_packages",
        )

        /** Null when this Android version does not let apps read the setting. */
        fun enabledNotificationListeners(ctx: Context): Set<String>? = runCatching {
            Settings.Secure.getString(ctx.contentResolver, "enabled_notification_listeners")
        }.getOrNull()?.split(':')?.mapNotNull { ComponentName.unflattenFromString(it)?.packageName }?.toSet()

        private fun hashFile(ctx: Context) = File(ctx.filesDir, "malware.bin")

        /** Hash count from the 12-byte file header, without loading the list (cheap for the UI). */
        fun hashCount(ctx: Context): Int = runCatching {
            java.io.RandomAccessFile(hashFile(ctx), "r").use { f -> f.seek(8); f.readInt() }
        }.getOrDefault(0)

        fun loadHashes(ctx: Context): HashIndex = HashIndex.readFrom(hashFile(ctx)) ?: HashIndex.EMPTY

        /**
         * Imports any text with SHA-256 hex strings in it: MalwareBazaar CSV/TXT exports, a plain
         * list, a CSV with other columns. Returns how many hashes are now loaded.
         */
        fun importHashes(ctx: Context, text: Sequence<String>): Int {
            val out = LongList(4096)
            val token = Regex("[0-9a-fA-F]{64}")
            for (line in text) {
                if (line.startsWith('#')) continue
                token.findAll(line).forEach { m -> HashIndex.sha256Prefix(m.value)?.let(out::add) }
            }
            val idx = out.toIndex()
            if (idx.size == 0) error("No SHA-256 hashes found in that file")
            idx.writeTo(hashFile(ctx))
            return idx.size
        }

    }
}
