package app.ghostwall.core

/** Everything the scanner learned about one installed app. Plain data so it is testable. */
data class AppFacts(
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
    val installer: String?,
    val targetSdk: Int,
    val grantedPermissions: Set<String>,
    val hasLauncherIcon: Boolean,
    val isDebuggable: Boolean,
    val accessibilityEnabled: Boolean,
    val deviceAdminActive: Boolean,
    val notificationListenerEnabled: Boolean,
    val knownMalwareHash: Boolean,
    /** Family name when the app matches known stalkerware indicators (package or signing key). */
    val stalkerware: String? = null,
)

enum class Verdict { OK, REVIEW, HIGH, MALWARE }

data class Reason(val weight: Int, val title: String, val detail: String)

data class Assessment(val facts: AppFacts, val score: Int, val verdict: Verdict, val reasons: List<Reason>)

/**
 * Scores an app by what it can do to you, not by its name.
 *
 * Weights follow how real Android malware works: banking trojans and stalkerware almost
 * always need an accessibility service, notification access or device admin, and are almost
 * always sideloaded. Single risky permissions alone (camera, mic) are common in honest apps,
 * so they weigh little; it is the combinations that matter.
 */
object RiskEngine {
    const val REVIEW_AT = 25
    const val HIGH_AT = 60

    val TRUSTED_INSTALLERS = setOf(
        "com.android.vending",            // Google Play
        "org.fdroid.fdroid",              // F-Droid
        "org.fdroid.basic",
        "com.aurora.store",
        "com.amazon.venezia",             // Amazon Appstore
        "com.sec.android.app.samsungapps",// Galaxy Store
        "com.huawei.appmarket",
        "com.xiaomi.market", "com.xiaomi.mipicks",
        "com.heytap.market", "com.oppo.market",
        "com.bbk.appstore", "com.vivo.appstore",
    )

    private const val P = "android.permission."

    /** [fromFile]: an APK not installed yet, so "sideloaded" and "hidden icon" say nothing about it. */
    fun assess(f: AppFacts, fromFile: Boolean = false): Assessment {
        val r = ArrayList<Reason>(8)
        val internet = (P + "INTERNET") in f.grantedPermissions
        fun has(p: String) = (P + p) in f.grantedPermissions

        if (f.stalkerware != null) r += Reason(100, "Known stalkerware: ${f.stalkerware}",
            "This app matches public indicators of stalkerware, software used to secretly spy on a person. " +
                "Before removing it, think about your safety: the person who installed it may notice. " +
                "Help: stopstalkerware.org")
        if (f.knownMalwareHash) r += Reason(100, "Matches a known malware file",
            "This exact app file is on your imported malware hash list. Uninstall it.")
        if (f.accessibilityEnabled) r += Reason(40, "Accessibility service is on",
            "It can read everything on screen and tap buttons for you. Banking trojans rely on this.")
        if (f.deviceAdminActive) r += Reason(25, "Device admin is on",
            "It can lock or wipe the phone and blocks normal uninstall until you turn it off.")
        if (f.notificationListenerEnabled) r += Reason(20, "Reads all notifications",
            "It sees every notification, including one-time login codes.")

        if (!f.isSystem) {
            val sideloaded = f.installer == null || f.installer !in TRUSTED_INSTALLERS
            if (sideloaded && !fromFile) r += Reason(15, "Installed from outside an app store",
                if (f.installer == null) "No installer recorded (adb or file manager)."
                else "Installed by ${f.installer}.")
            if (!f.hasLauncherIcon && !fromFile) r += Reason(10, "No icon in the app drawer",
                "Hidden apps are harder to notice. Keyboards and plugins do this too.")
            if ((has("READ_SMS") || has("RECEIVE_SMS")) && internet) r += Reason(20, "Reads SMS and uses the internet",
                "It could forward your SMS codes to someone else.")
            if (has("SYSTEM_ALERT_WINDOW")) r += Reason(10, "Draws over other apps",
                "Overlays can fake login screens on top of real apps.")
            if (has("REQUEST_INSTALL_PACKAGES")) r += Reason(10, "Can install other apps",
                "Droppers use this to pull in more malware after install.")
            if (has("READ_CALL_LOG") || has("PROCESS_OUTGOING_CALLS")) r += Reason(10, "Reads your call history", "")
            if (has("ACCESS_BACKGROUND_LOCATION")) r += Reason(10, "Tracks location in the background", "")
            if (has("RECORD_AUDIO") && internet) r += Reason(5, "Microphone and internet", "")
            if (has("CAMERA") && internet) r += Reason(5, "Camera and internet", "")
            if (has("READ_CONTACTS") && internet) r += Reason(5, "Contacts and internet", "")
            if (f.targetSdk in 1..22) r += Reason(15, "Built for Android 5 or older",
                "Old apps skip the permission prompts newer Android shows.")
            if (f.isDebuggable) r += Reason(10, "Debug build",
                "Release apps are never debuggable. This one was built for testing or repackaged.")
        }

        r.sortByDescending { it.weight }
        val score = r.sumOf { it.weight }.coerceAtMost(100)
        val verdict = when {
            f.knownMalwareHash || f.stalkerware != null -> Verdict.MALWARE
            score >= HIGH_AT -> Verdict.HIGH
            score >= REVIEW_AT -> Verdict.REVIEW
            else -> Verdict.OK
        }
        return Assessment(f, score, verdict, r)
    }
}
