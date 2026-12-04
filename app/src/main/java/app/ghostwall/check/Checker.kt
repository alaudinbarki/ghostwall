package app.ghostwall.check

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import app.ghostwall.core.Assessment
import app.ghostwall.core.Brands
import app.ghostwall.core.HashIndex
import app.ghostwall.core.KeyAttestation
import app.ghostwall.core.LinkChecker
import app.ghostwall.core.Lists
import app.ghostwall.core.NamedList
import app.ghostwall.core.PublicSuffixes
import app.ghostwall.core.Reason
import app.ghostwall.core.RiskEngine
import app.ghostwall.scan.AppScanner
import app.ghostwall.shield.Blocklist
import app.ghostwall.shield.ListSource
import java.io.File
import java.security.MessageDigest

/**
 * Builds the link checker from the bundled data and the Shield's downloaded lists. Built when a
 * check runs and dropped with [release] when the result is closed, so the lists (a few MB) are
 * not kept in memory while nothing is being checked.
 */
object Checker {
    @Volatile private var cached: LinkChecker? = null
    @Volatile private var key = 0L
    // Small (about 300 KB) and needed by every check: parsed once per process.
    @Volatile private var psl: PublicSuffixes? = null
    @Volatile private var brands: Brands? = null

    private fun listsKey(ctx: Context) = ListSource.entries.sumOf { Blocklist.updatedAt(ctx, it) }

    fun get(ctx: Context): LinkChecker {
        val k = listsKey(ctx)
        cached?.takeIf { key == k }?.let { return it }
        synchronized(this) {
            val psl = psl ?: ctx.assets.open("public_suffix.txt").bufferedReader().use { r -> PublicSuffixes(r.readLines().asSequence()) }.also { psl = it }
            val brands = brands ?: ctx.assets.open("brands.txt").bufferedReader().use { r -> Brands(r.readLines().asSequence()) }.also { brands = it }
            val named = ArrayList<NamedList>()
            named += NamedList("stalkerware servers", true, Blocklist.stalkerwareHosts(ctx), wildcard = false)
            for (src in ListSource.entries) {
                val idx = Blocklist.read(ctx, src).takeIf { it.size > 0 } ?: continue
                named += NamedList(NAMES.getValue(src), src in DANGEROUS, idx, src.wildcard)
            }
            named += NamedList("Ghostwall ads and trackers", false, Blocklist.builtin(ctx), wildcard = true)
            return LinkChecker(psl, brands, Lists(named)).also { cached = it; key = k }
        }
    }

    fun release() { cached = null }

    /** True when at least one list of dangerous sites is downloaded; otherwise checks rely on patterns only. */
    fun hasThreatLists(ctx: Context) = DANGEROUS.any { Blocklist.count(ctx, it) > 0 }

    private val DANGEROUS = setOf(ListSource.THREATS, ListSource.PHISHING, ListSource.SCAM)
    private val NAMES = mapOf(
        ListSource.ADS to "ads",
        ListSource.THREATS to "malware and phishing",
        ListSource.PHISHING to "phishing",
        ListSource.SCAM to "scam and fake shop",
        ListSource.BYPASS to "VPN and proxy bypass",
        ListSource.CUSTOM to "your custom",
    )
}

/** What an APK file would be if you installed it. */
data class ApkReport(
    val label: String,
    val packageName: String,
    val version: String,
    val signer: String?,
    val sizeBytes: Long,
    val assessment: Assessment,
    /** Extra findings only a file can show (fake copy of an installed app, same developer...). */
    val extra: List<Reason>,
)

object ApkChecker {
    private const val MAX_BYTES = 300L * 1024 * 1024

    /** Copies the shared file to private cache (Android can only read APKs from a path), checks it, deletes it. */
    fun check(ctx: Context, uri: Uri): ApkReport {
        val tmp = File(ctx.cacheDir, "check.apk")
        try {
            val md = MessageDigest.getInstance("SHA-256")
            var size = 0L
            val input = ctx.contentResolver.openInputStream(uri) ?: error("Can't open that file")
            input.use { inp ->
                tmp.outputStream().use { out ->
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val n = inp.read(buf); if (n < 0) break
                        size += n
                        if (size > MAX_BYTES) error("File is bigger than 300 MB")
                        md.update(buf, 0, n); out.write(buf, 0, n)
                    }
                }
            }
            return inspect(ctx, tmp, md.digest(), size)
        } finally {
            tmp.delete()
        }
    }

    @Suppress("DEPRECATION")
    private fun inspect(ctx: Context, file: File, sha256: ByteArray, size: Long): ApkReport {
        val pm = ctx.packageManager
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or
            (if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES)
        val pi = pm.getPackageArchiveInfo(file.path, flags) ?: error("This is not a valid Android app file")
        val ai = pi.applicationInfo ?: error("This is not a valid Android app file")
        ai.sourceDir = file.path; ai.publicSourceDir = file.path // lets Android read the label and icon from the file
        val label = runCatching { ai.loadLabel(pm).toString() }.getOrDefault(pi.packageName)
        val fileSigners = signers(pi)
        val sha1s = fileSigners.map { sha("SHA-1", it).uppercase() }

        val hashes = AppScanner.loadHashes(ctx)
        val facts = app.ghostwall.core.AppFacts(
            packageName = pi.packageName, label = label, isSystem = false, installer = null,
            targetSdk = ai.targetSdkVersion,
            // Not installed yet: judge what it asks for, since the user is about to be asked to allow it.
            grantedPermissions = pi.requestedPermissions.orEmpty().toSet(),
            hasLauncherIcon = true, isDebuggable = ai.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0,
            accessibilityEnabled = false, deviceAdminActive = false, notificationListenerEnabled = false,
            knownMalwareHash = hashes.size > 0 && HashIndex.sha256Prefix(sha256) in hashes,
            stalkerware = AppScanner.stalkerwareIndex(ctx).match(pi.packageName, sha1s),
        )
        val a = RiskEngine.assess(facts, fromFile = true)

        val extra = ArrayList<Reason>()
        val installed = runCatching { pm.getPackageInfo(pi.packageName, flags) }.getOrNull()
        if (installed != null) {
            val same = signers(installed).map { sha("SHA-256", it) }.toSet()
            val mine = fileSigners.map { sha("SHA-256", it) }.toSet()
            val installedLabel = installed.applicationInfo?.loadLabel(pm)?.toString() ?: pi.packageName
            extra += if (same.isNotEmpty() && same == mine) Reason(-20, "Same developer as your installed $installedLabel",
                "Signed with the same key, so this is a real update of the app you have.")
            else Reason(80, "Not from the developer of your installed $installedLabel",
                "It uses the same app name but a different signing key. This is how fake copies with malware inside are made. Don't install it.")
        }
        if (fileSigners.isEmpty()) extra += Reason(50, "Not signed", "Android refuses unsigned apps; this file is broken or tampered with.")
        if (pi.services.orEmpty().any { it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE" }) extra += Reason(25, "Can ask for accessibility control",
            "After install it may ask you to turn on its accessibility service. Banking malware does this to read your screen. Say no unless you know why it needs it.")
        return ApkReport(label, pi.packageName, pi.versionName ?: "?", fileSigners.firstOrNull()?.let { sha("SHA-256", it) }, size, a, extra)
    }

    @Suppress("DEPRECATION")
    private fun signers(pi: PackageInfo): List<ByteArray> {
        val s = if (Build.VERSION.SDK_INT >= 28) pi.signingInfo?.let { if (it.hasMultipleSigners()) it.apkContentsSigners else it.signingCertificateHistory } else pi.signatures
        return s.orEmpty().map { it.toByteArray() }
    }

    private fun sha(alg: String, b: ByteArray) = KeyAttestation.hex(MessageDigest.getInstance(alg).digest(b))
}
