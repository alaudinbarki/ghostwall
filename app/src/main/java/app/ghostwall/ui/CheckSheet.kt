package app.ghostwall.ui

import android.content.ClipboardManager
import android.net.Uri
import android.text.InputType
import android.text.format.Formatter
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.LinearLayout
import app.ghostwall.Bg
import app.ghostwall.MainActivity
import app.ghostwall.R
import app.ghostwall.audit.Level
import app.ghostwall.check.ApkChecker
import app.ghostwall.check.ApkReport
import app.ghostwall.check.Checker
import app.ghostwall.core.Finding
import app.ghostwall.core.LinkReport
import app.ghostwall.core.LinkVerdict
import app.ghostwall.core.MessageReport
import app.ghostwall.core.Verdict
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.progressindicator.LinearProgressIndicator
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import com.google.android.material.R as M

/** The "check a link or message" box on the Status screen. */
class CheckPanel(private val a: MainActivity) {
    private val edit = TextInputEditText(a).apply {
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_VARIATION_URI
        minLines = 2
        maxLines = 6
        // What people check is often private (bank SMS, codes): the keyboard must not learn it.
        imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
        importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
    }
    private val field = TextInputLayout(a, null, M.attr.textInputOutlinedStyle).apply {
        hint = a.getString(R.string.check_hint)
        addView(edit)
        layoutParams = LinearLayout.LayoutParams(MATCH, WRAP).apply { setMargins(a.dp(16), a.dp(4), a.dp(16), 0) }
    }

    val view: View = a.column().apply {
        addView(field)
        addView(a.buttonRow(
            a.button(a.getString(R.string.check_button)) { go() },
            a.button(a.getString(R.string.check_paste), TONAL) { paste() },
        ).apply { (layoutParams as? LinearLayout.LayoutParams)?.topMargin = a.dp(8) })
        addView(a.buttonRow(a.button(a.getString(R.string.check_apk), OUTLINED) {
            a.pickFile(arrayOf("application/vnd.android.package-archive", "application/octet-stream")) { CheckSheet.apk(a, it) }
        }))
        addView(a.prose(a.getString(R.string.check_share_hint)))
    }

    private fun paste() {
        val clip = a.getSystemService(ClipboardManager::class.java)?.primaryClip
        val t = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(a)?.toString().orEmpty()
        if (t.isBlank()) { a.snack(a.getString(R.string.check_clipboard_empty)); return }
        edit.setText(t)
        go()
    }

    private fun go() {
        val t = edit.text?.toString().orEmpty().trim()
        if (t.isEmpty()) { field.error = a.getString(R.string.check_empty); return }
        field.error = null
        CheckSheet.text(a, t)
    }
}

/** Shows the result of a check in a bottom sheet: verdict, reasons good and bad, and what to do. */
object CheckSheet {
    private const val MAX_TEXT = 5000

    private fun open(a: MainActivity, title: String): Pair<BottomSheetDialog, LinearLayout> {
        val sheet = BottomSheetDialog(a)
        val (sv, c) = a.scrollColumn()
        c.setPadding(0, a.dp(8), 0, a.dp(24))
        c.addView(a.text(title, M.attr.textAppearanceTitleLarge).apply {
            setPadding(a.dp(16), a.dp(8), a.dp(16), a.dp(8))
            androidx.core.view.ViewCompat.setAccessibilityHeading(this, true)
        })
        c.addView(LinearProgressIndicator(a).apply { isIndeterminate = true; tag = "progress" },
            LinearLayout.LayoutParams(MATCH, WRAP).apply { setMargins(a.dp(16), a.dp(8), a.dp(16), a.dp(8)) })
        // The sheet is its own window: keep it as private as the rest of Ghostwall.
        sheet.window?.let { w ->
            if (!app.ghostwall.Prefs(a).allowScreenshots) w.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
            w.decorView.filterTouchesWhenObscured = true
        }
        sheet.setOnDismissListener { Checker.release() }
        sheet.setContentView(sv)
        sheet.show()
        return sheet to c
    }

    private fun LinearLayout.doneLoading() { findViewWithTag<View>("progress")?.let(::removeView) }

    private fun LinearLayout.failed(a: MainActivity, msg: String) {
        (getChildAt(0) as android.widget.TextView).text = a.getString(R.string.check_title_failed)
        addView(a.prose(msg))
    }

    fun text(a: MainActivity, raw: String) {
        val input = raw.take(MAX_TEXT)
        val (sheet, c) = open(a, a.getString(R.string.check_checking))
        Bg.run({ Checker.get(a).checkMessage(input) to Checker.hasThreatLists(a) }) { r ->
            if (!sheet.isShowing) return@run
            c.doneLoading()
            val (rep, lists) = r.getOrElse { e ->
                c.failed(a, a.getString(R.string.check_failed, e.message)); return@run
            }
            render(a, c, rep, lists) { sheet.dismiss() }
        }
    }

    private fun render(a: MainActivity, c: LinearLayout, rep: MessageReport, lists: Boolean, close: () -> Unit) {
        (c.getChildAt(0) as android.widget.TextView).text = a.getString(headline(rep.verdict))
        val panel = a.panel()
        panel.addView(a.kv(a.getString(R.string.check_key_verdict), a.getString(word(rep.verdict)), color(rep.verdict)))
        rep.links.singleOrNull()?.let { l -> panel.addView(a.kv(a.getString(R.string.check_key_site), l.site ?: l.host, M.attr.colorOnSurface)) }
        if (rep.links.size > 1) panel.addView(a.kv(a.getString(R.string.check_key_links), rep.links.size.toString(), M.attr.colorOnSurface))
        panel.addView(a.kv(a.getString(R.string.check_key_risk), "${rep.score}/100", color(rep.verdict)))
        c.addView(panel)
        c.addView(a.prose(a.getString(nextStep(rep.verdict))))

        if (rep.text.isNotEmpty()) {
            c.addView(a.section(a.getString(R.string.check_section_message)))
            findings(a, c, rep.text)
        }
        for (l in rep.links) link(a, c, l, showHeader = true)
        if (rep.links.isEmpty() && rep.text.isEmpty()) c.addView(a.prose(a.getString(R.string.check_nothing_found)))
        if (!lists) {
            c.addView(a.prose(a.getString(R.string.check_no_lists)))
            c.addView(a.buttonRow(a.button(a.getString(R.string.check_get_lists), TONAL) { close(); a.goTo(MainActivity.TAB_SHIELD) }))
        }
        c.addView(a.prose(a.getString(R.string.check_private)).apply { setTextColor(a.attrColor(M.attr.colorOnSurfaceVariant)) })
    }

    private fun link(a: MainActivity, c: LinearLayout, l: LinkReport, showHeader: Boolean) {
        if (showHeader) c.addView(a.section(l.host.take(60)))
        if (l.site != null && l.host != l.site && l.host != "www.${l.site}") c.addView(a.prose(a.getString(R.string.check_real_site, l.site)))
        findings(a, c, l.findings)
    }

    private fun findings(a: MainActivity, c: LinearLayout, f: List<Finding>) {
        f.forEachIndexed { i, x ->
            if (i > 0) c.addView(a.divider())
            val lvl = when {
                x.weight >= 40 -> Level.RISK
                x.weight >= 10 -> Level.WARN
                x.weight < 0 -> Level.OK
                else -> Level.INFO
            }
            c.addView(a.infoRow(levelIcon(lvl), levelColorAttr(lvl), x.title, x.detail))
        }
    }

    fun apk(a: MainActivity, uri: Uri) {
        val (sheet, c) = open(a, a.getString(R.string.check_checking_apk))
        Bg.run({ ApkChecker.check(a, uri) }) { r ->
            if (!sheet.isShowing) return@run
            c.doneLoading()
            val rep = r.getOrElse { e -> c.failed(a, a.getString(R.string.check_apk_failed, e.message)); return@run }
            renderApk(a, c, rep)
        }
    }

    private fun renderApk(a: MainActivity, c: LinearLayout, rep: ApkReport) {
        val extraScore = rep.extra.sumOf { it.weight.coerceAtLeast(0) }
        val score = (rep.assessment.score + extraScore).coerceIn(0, 100)
        val v = when {
            rep.assessment.verdict == Verdict.MALWARE || rep.extra.any { it.weight >= 80 } -> LinkVerdict.DANGEROUS
            score >= 25 -> LinkVerdict.SUSPICIOUS
            else -> LinkVerdict.NO_SIGNS
        }
        (c.getChildAt(0) as android.widget.TextView).text = rep.label
        val panel = a.panel()
        panel.addView(a.kv(a.getString(R.string.check_key_verdict), a.getString(apkWord(v, score)), color(v)))
        panel.addView(a.kv(a.getString(R.string.check_key_package), rep.packageName, M.attr.colorOnSurface))
        panel.addView(a.kv(a.getString(R.string.check_key_version), rep.version, M.attr.colorOnSurface))
        panel.addView(a.kv(a.getString(R.string.check_key_size), Formatter.formatShortFileSize(a, rep.sizeBytes), M.attr.colorOnSurface))
        panel.addView(a.kv(a.getString(R.string.check_key_signer), rep.signer?.take(16)?.chunked(4)?.joinToString(":") ?: "-", M.attr.colorOnSurfaceVariant))
        panel.addView(a.kv(a.getString(R.string.check_key_risk), "$score/100", color(v)))
        c.addView(panel)
        c.addView(a.prose(a.getString(when (v) {
            LinkVerdict.DANGEROUS -> R.string.check_apk_next_danger
            LinkVerdict.SUSPICIOUS -> R.string.check_apk_next_review
            else -> R.string.check_apk_next_ok
        })))
        val all = (rep.extra.map { Finding(it.weight, it.title, it.detail) } +
            rep.assessment.reasons.map { Finding(it.weight, it.title, it.detail) }).sortedWith(app.ghostwall.core.LinkChecker.BAD_FIRST)
        c.addView(a.section(a.getString(R.string.check_section_reasons)))
        if (all.isEmpty()) c.addView(a.prose(a.getString(R.string.check_apk_no_reasons))) else findings(a, c, all)
        c.addView(a.prose(a.getString(R.string.check_private)).apply { setTextColor(a.attrColor(M.attr.colorOnSurfaceVariant)) })
    }

    private fun headline(v: LinkVerdict) = when (v) {
        LinkVerdict.DANGEROUS -> R.string.check_title_danger
        LinkVerdict.SUSPICIOUS -> R.string.check_title_suspicious
        LinkVerdict.OFFICIAL -> R.string.check_title_official
        LinkVerdict.NO_SIGNS -> R.string.check_title_no_signs
    }

    private fun word(v: LinkVerdict) = when (v) {
        LinkVerdict.DANGEROUS -> R.string.check_word_danger
        LinkVerdict.SUSPICIOUS -> R.string.check_word_suspicious
        LinkVerdict.OFFICIAL -> R.string.check_word_official
        LinkVerdict.NO_SIGNS -> R.string.check_word_no_signs
    }

    private fun apkWord(v: LinkVerdict, score: Int) = when {
        v == LinkVerdict.DANGEROUS -> R.string.check_word_dont_install
        score >= 60 -> R.string.check_word_high
        v == LinkVerdict.SUSPICIOUS -> R.string.check_word_review
        else -> R.string.check_word_no_signs
    }

    private fun nextStep(v: LinkVerdict) = when (v) {
        LinkVerdict.DANGEROUS -> R.string.check_next_danger
        LinkVerdict.SUSPICIOUS -> R.string.check_next_suspicious
        LinkVerdict.OFFICIAL -> R.string.check_next_official
        LinkVerdict.NO_SIGNS -> R.string.check_next_no_signs
    }

    private fun color(v: LinkVerdict) = when (v) {
        LinkVerdict.DANGEROUS -> M.attr.colorError
        LinkVerdict.SUSPICIOUS -> M.attr.colorTertiary
        LinkVerdict.OFFICIAL -> M.attr.colorPrimary
        LinkVerdict.NO_SIGNS -> M.attr.colorOnSurface
    }
}
