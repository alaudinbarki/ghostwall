package app.ghostwall

import android.Manifest
import android.animation.ValueAnimator
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.View
import android.widget.FrameLayout
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import app.ghostwall.core.Verdict
import app.ghostwall.scan.AppScanner
import app.ghostwall.shield.ShieldStats
import app.ghostwall.shield.ShieldVpnService
import app.ghostwall.ui.AppsScreen
import app.ghostwall.ui.MonitorScreen
import app.ghostwall.ui.Screen
import app.ghostwall.ui.ShieldScreen
import app.ghostwall.ui.StatusScreen
import com.google.android.material.navigation.NavigationBarView
import com.google.android.material.snackbar.Snackbar

class MainActivity : AppCompatActivity() {

    private lateinit var content: FrameLayout
    private lateinit var nav: NavigationBarView
    private val screens = arrayOfNulls<Screen>(5)
    private var current = -1
    private var onVpnGranted: (() -> Unit)? = null
    private var onFilePicked: ((Uri) -> Unit)? = null
    private var onAdminResult: (() -> Unit)? = null

    private val vpnConsent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) onVpnGranted?.invoke()
        onVpnGranted = null
    }
    private val notifPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) {}
    private val filePicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) onFilePicked?.invoke(uri)
        onFilePicked = null
    }
    private var onSaveTo: ((Uri) -> Unit)? = null
    private val fileSaver = registerForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri ->
        if (uri != null) onSaveTo?.invoke(uri)
        onSaveTo = null
    }

    /** Asks where to save a file (used to export out of the vault). */
    fun saveFile(name: String, then: (Uri) -> Unit) { onSaveTo = then; fileSaver.launch(name) }

    private val adminRequest = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        onAdminResult?.invoke(); onAdminResult = null
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, false)
        setContentView(R.layout.activity_main)
        protectWindow()
        content = findViewById(R.id.content)
        nav = findViewById(R.id.nav)
        val toolbar = findViewById<View>(R.id.toolbar)
        val isRail = nav !is com.google.android.material.bottomnavigation.BottomNavigationView

        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.root)) { root, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
            toolbar.setPadding(toolbar.paddingLeft, bars.top, toolbar.paddingRight, 0)
            root.setPadding(bars.left, 0, bars.right, 0)
            val side = readableInset(isRail)
            content.setPadding(side, 0, side, if (isRail) bars.bottom else 0)
            insets
        }

        nav.setOnItemSelectedListener { show(TAB_IDS.indexOf(it.itemId)); true }
        val tab = intent.getIntExtra(EXTRA_TAB, savedInstanceState?.getInt("tab") ?: TAB_STATUS)
        nav.selectedItemId = TAB_IDS[tab.coerceIn(0, 4)]
        if (current < 0) show(tab.coerceIn(0, 4))
        if (savedInstanceState == null) handleCheck(intent)
    }

    /**
     * Something shared to Ghostwall ("Share > Ghostwall") or text selected in another app
     * ("Check with Ghostwall"): check it right away. Nothing is stored.
     */
    private fun handleCheck(i: Intent?) {
        if (i == null) return
        when (i.action) {
            Intent.ACTION_PROCESS_TEXT -> i.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString()
            Intent.ACTION_SEND -> if (i.type == "text/plain") listOfNotNull(i.getStringExtra(Intent.EXTRA_SUBJECT), i.getStringExtra(Intent.EXTRA_TEXT)).joinToString("\n")
                else null
            else -> null
        }?.takeIf { it.isNotBlank() }?.let { goTo(TAB_STATUS); app.ghostwall.ui.CheckSheet.text(this, it); return }
        if (i.action == Intent.ACTION_SEND) {
            @Suppress("DEPRECATION")
            val uri = if (Build.VERSION.SDK_INT >= 33) i.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                else i.getParcelableExtra(Intent.EXTRA_STREAM) as? Uri
            if (uri != null) { goTo(TAB_STATUS); app.ghostwall.ui.CheckSheet.apk(this, uri) }
        }
    }

    /**
     * Ghostwall protecting itself on screen:
     * - no screenshots, screen recording or recent-apps preview (unless the user allows them),
     * - taps are ignored while another app draws on top (tap-jacking can't switch protection off),
     * - on Android 14+, screen content is hidden from accessibility services that aren't real
     *   accessibility tools: spyware abusing accessibility sees nothing, TalkBack still works.
     */
    fun protectWindow() {
        if (Prefs(this).allowScreenshots) window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        else window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        window.decorView.filterTouchesWhenObscured = true
        if (Build.VERSION.SDK_INT >= 34) window.decorView.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
    }

    /** On tablets, keep lines readable: cap content at 760dp and center it. */
    private fun readableInset(isRail: Boolean): Int {
        val avail = resources.configuration.screenWidthDp - (if (isRail) 80 else 0)
        val extra = ((avail - 760) / 2).coerceAtLeast(0)
        return (extra * resources.displayMetrics.density).toInt()
    }

    override fun onConfigurationChanged(newConfig: android.content.res.Configuration) {
        super.onConfigurationChanged(newConfig)
        ViewCompat.requestApplyInsets(findViewById(R.id.root))
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        val tab = intent.getIntExtra(EXTRA_TAB, -1)
        if (tab in 0..4) nav.selectedItemId = TAB_IDS[tab]
        handleCheck(intent)
    }

    override fun onSaveInstanceState(out: Bundle) {
        super.onSaveInstanceState(out)
        out.putInt("tab", current)
    }

    private fun screen(i: Int): Screen = screens[i] ?: when (i) {
        TAB_STATUS -> StatusScreen(this)
        TAB_APPS -> AppsScreen(this)
        TAB_SHIELD -> ShieldScreen(this)
        TAB_MONITOR -> MonitorScreen(this)
        else -> app.ghostwall.ui.VaultScreen(this)
    }.also { screens[i] = it }

    fun show(i: Int) {
        if (i == current || i < 0) return
        if (current >= 0) screens[current]?.onHide()
        current = i
        val s = screen(i)
        content.removeAllViews()
        content.addView(s.root)
        s.onShow()
    }

    fun goTo(tab: Int) { nav.selectedItemId = TAB_IDS[tab] }

    override fun onResume() {
        super.onResume()
        if (current >= 0) screens[current]?.onShow()
        startCursor()
        resumeShieldIfWanted()
        Bg.fire { app.ghostwall.watch.BackgroundWatch.schedule(this) } // binder call: keep off the main thread
        checkNewApps()
    }

    override fun onPause() {
        if (current >= 0) screens[current]?.onHide()
        Bg.main.removeCallbacks(blink)
        super.onPause()
    }

    /**
     * One authored moment: the title cursor blinks like a shell prompt. A 530 ms timer, not an
     * animator (an animator redraws at 60 fps), and only for a few seconds. Static when the
     * system turns animations off.
     */
    private var blinksLeft = 0

    /** Blinks like a shell prompt for ~6 s after opening, then stays solid: an idle screen redraws nothing. */
    private val blink = object : Runnable {
        override fun run() {
            val c = findViewById<View>(R.id.title_cursor)
            if (blinksLeft-- <= 0) { c.visibility = View.VISIBLE; return }
            c.visibility = if (c.visibility == View.VISIBLE) View.INVISIBLE else View.VISIBLE
            Bg.main.postDelayed(this, 530)
        }
    }

    private fun startCursor() {
        Bg.main.removeCallbacks(blink)
        findViewById<View>(R.id.title_cursor).visibility = View.VISIBLE
        blinksLeft = 12
        if (ValueAnimator.areAnimatorsEnabled()) Bg.main.postDelayed(blink, 530)
    }

    private fun resumeShieldIfWanted() {
        val prefs = Prefs(this)
        if (!prefs.shieldWanted || ShieldStats.running) return
        // VpnService.prepare is a binder call into system_server. It is normally instant, but
        // right after boot it can block for seconds, so it must not run on the main thread.
        Bg.run({ VpnService.prepare(this) == null }) { r ->
            if (isFinishing || ShieldStats.running) return@run
            if (r.getOrDefault(false)) { ShieldVpnService.start(this); return@run }
            // The VPN permission was taken away (another VPN app, or the user in Settings).
            prefs.shieldWanted = false
            Snackbar.make(content, getString(R.string.main_shield_removed), Snackbar.LENGTH_LONG)
                .setAction(getString(R.string.main_turn_on)) { goTo(TAB_SHIELD) }.show()
        }
    }

    /** Apps installed since the last open get checked right away; no background job needed. */
    private fun checkNewApps() {
        val prefs = Prefs(this)
        Bg.run({
            val scanner = AppScanner(this)
            val (changed, seq) = scanner.changedSince(prefs.changedPackagesSeq)
            val first = prefs.changedPackagesSeq == 0
            prefs.changedPackagesSeq = seq
            if (first) emptyList() else {
                val hashes = AppScanner.loadHashes(this)
                changed.filter { it != packageName }.mapNotNull { scanner.scanOne(it, hashes) }
                    .filter { it.verdict >= Verdict.REVIEW }
            }
        }) { r ->
            val risky = r.getOrNull().orEmpty()
            if (risky.isEmpty() || isFinishing) return@run
            val msg = if (risky.size == 1) getString(R.string.main_new_app, risky[0].facts.label)
            else getString(R.string.main_new_apps, risky.size)
            Snackbar.make(content, msg, Snackbar.LENGTH_LONG).setAction(getString(R.string.main_review)) { goTo(TAB_APPS) }.show()
        }
    }

    // --- Flows the screens call into ---

    fun snack(msg: String) = Snackbar.make(content, msg, Snackbar.LENGTH_LONG).show()

    fun askNotifications() {
        if (Build.VERSION.SDK_INT >= 33 && !Notifier.canPost(this)) notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
    }

    fun withVpnConsent(then: () -> Unit) {
        Bg.run({ VpnService.prepare(this) }) { r ->
            if (isFinishing) return@run
            val i = r.getOrNull()
            if (i == null) then() else { onVpnGranted = then; vpnConsent.launch(i) }
        }
    }

    fun pickFile(types: Array<String> = arrayOf("text/*", "application/octet-stream", "*/*"), then: (Uri) -> Unit) {
        onFilePicked = then
        filePicker.launch(types)
    }

    fun requestAdmin(i: Intent, then: () -> Unit) { onAdminResult = then; adminRequest.launch(i) }

    fun openSettings(action: String, pkg: String? = null) {
        val i = Intent(action).apply { if (pkg != null) data = Uri.fromParts("package", pkg, null) }
        try { startActivity(i) } catch (_: ActivityNotFoundException) {
            runCatching { startActivity(Intent(Settings.ACTION_SETTINGS)) }
        }
    }

    companion object {
        const val EXTRA_TAB = "tab"
        const val TAB_STATUS = 0
        const val TAB_APPS = 1
        const val TAB_SHIELD = 2
        const val TAB_MONITOR = 3
        const val TAB_VAULT = 4
        private val TAB_IDS = intArrayOf(R.id.tab_status, R.id.tab_apps, R.id.tab_shield, R.id.tab_monitor, R.id.tab_vault)
    }
}
