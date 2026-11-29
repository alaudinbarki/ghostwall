package app.ghostwall.ui

import android.content.Context
import android.content.res.ColorStateList
import android.graphics.drawable.GradientDrawable
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.annotation.AttrRes
import androidx.annotation.DrawableRes
import androidx.annotation.StyleRes
import androidx.core.widget.NestedScrollView
import app.ghostwall.R
import app.ghostwall.audit.Level
import app.ghostwall.core.Verdict
import com.google.android.material.button.MaterialButton
import com.google.android.material.color.MaterialColors

/** Small view builders. Screens are built in code: no inflation cost, no layout files to drift. */

fun Context.dp(v: Int) = (v * resources.displayMetrics.density).toInt()

fun View.attrColor(@AttrRes a: Int) = MaterialColors.getColor(this, a)
fun Context.attrColor(@AttrRes a: Int) = MaterialColors.getColor(this, a, 0)

fun Context.attrStyle(@AttrRes a: Int): Int {
    val tv = TypedValue(); theme.resolveAttribute(a, tv, true); return tv.resourceId
}

val MATCH = ViewGroup.LayoutParams.MATCH_PARENT
val WRAP = ViewGroup.LayoutParams.WRAP_CONTENT

fun Context.column() = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    layoutParams = ViewGroup.LayoutParams(MATCH, WRAP)
}

fun Context.scrollColumn(): Pair<NestedScrollView, LinearLayout> {
    val col = column().apply { setPadding(0, 0, 0, dp(24)) }
    val sv = NestedScrollView(this).apply {
        layoutParams = ViewGroup.LayoutParams(MATCH, MATCH)
        isFillViewport = true
        clipToPadding = false
        addView(col)
    }
    return sv to col
}

fun Context.text(
    s: CharSequence = "",
    @AttrRes appearance: Int = com.google.android.material.R.attr.textAppearanceBodyMedium,
    @AttrRes color: Int = com.google.android.material.R.attr.colorOnSurface,
) = TextView(this).apply {
    setTextAppearance(attrStyle(appearance))
    setTextColor(attrColor(color))
    text = s
}

fun Context.styled(s: CharSequence, @StyleRes style: Int) = TextView(this, null, 0, style).apply { text = s }

fun Context.section(s: String) = TextView(this, null, 0, R.style.GwSection).apply {
    layoutParams = LinearLayout.LayoutParams(MATCH, WRAP)
    text = "> $s"
    contentDescription = s
    androidx.core.view.ViewCompat.setAccessibilityHeading(this, true)
}

fun Context.prose(s: CharSequence) = TextView(this, null, 0, R.style.GwProse).apply {
    layoutParams = LinearLayout.LayoutParams(MATCH, WRAP)
    text = s
}

fun Context.button(label: String, style: Int = 0, onClick: (View) -> Unit) =
    MaterialButton(this, null, if (style == 0) com.google.android.material.R.attr.materialButtonStyle else style).apply {
        text = label
        setOnClickListener(onClick)
    }

val OUTLINED = com.google.android.material.R.attr.materialButtonOutlinedStyle
val TONAL = R.attr.gwTonalButtonStyle
val TEXT_BTN = com.google.android.material.R.attr.borderlessButtonStyle

fun Context.buttonRow(vararg buttons: View) = LinearLayout(this).apply {
    orientation = LinearLayout.HORIZONTAL
    setPadding(dp(16), dp(4), dp(16), dp(4))
    buttons.forEachIndexed { i, b ->
        addView(b, LinearLayout.LayoutParams(WRAP, WRAP).apply { if (i > 0) marginStart = dp(8) })
    }
}

/** Filled surface block with 12dp corners, used for the status readout and the chart. */
fun Context.panel(): LinearLayout = column().apply {
    background = GradientDrawable().apply {
        cornerRadius = dp(12).toFloat()
        setColor(attrColor(com.google.android.material.R.attr.colorSurfaceContainer))
    }
    setPadding(dp(16), dp(12), dp(16), dp(12))
    layoutParams = LinearLayout.LayoutParams(MATCH, WRAP).apply { setMargins(dp(16), dp(4), dp(16), dp(4)) }
}

fun levelColorAttr(l: Level) = when (l) {
    Level.OK -> com.google.android.material.R.attr.colorPrimary
    Level.INFO -> com.google.android.material.R.attr.colorOnSurfaceVariant
    Level.WARN -> com.google.android.material.R.attr.colorTertiary
    Level.RISK -> com.google.android.material.R.attr.colorError
}

fun levelIcon(l: Level) = when (l) {
    Level.OK -> R.drawable.ic_check_circle
    Level.INFO -> R.drawable.ic_check_circle
    Level.WARN -> R.drawable.ic_warning
    Level.RISK -> R.drawable.ic_gpp_bad
}

fun verdictLevel(v: Verdict) = when (v) {
    Verdict.OK -> Level.OK
    Verdict.REVIEW -> Level.WARN
    Verdict.HIGH, Verdict.MALWARE -> Level.RISK
}

/** Icon + title + detail, optionally with a trailing action. 56dp minimum, full-width tap target. */
fun Context.infoRow(
    @DrawableRes icon: Int, @AttrRes tint: Int, title: CharSequence, detail: CharSequence?,
    action: String? = null, onAction: (() -> Unit)? = null,
): LinearLayout = LinearLayout(this).apply {
    orientation = LinearLayout.HORIZONTAL
    gravity = Gravity.CENTER_VERTICAL
    minimumHeight = dp(56)
    setPadding(dp(16), dp(10), dp(8), dp(10))
    layoutParams = LinearLayout.LayoutParams(MATCH, WRAP)
    addView(ImageView(context).apply {
        setImageResource(icon)
        imageTintList = ColorStateList.valueOf(attrColor(tint))
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
    }, LinearLayout.LayoutParams(dp(24), dp(24)).apply { gravity = Gravity.TOP; topMargin = dp(2) })
    val col = column().apply { setPadding(dp(16), 0, dp(8), 0) }
    col.addView(text(title, com.google.android.material.R.attr.textAppearanceTitleSmall))
    if (!detail.isNullOrEmpty()) col.addView(text(detail, color = com.google.android.material.R.attr.colorOnSurfaceVariant).apply {
        setPadding(0, dp(2), 0, 0)
    })
    addView(col, LinearLayout.LayoutParams(0, WRAP, 1f))
    if (action != null && onAction != null) addView(button(action, TEXT_BTN) { onAction() })
}

/** Key/value line for the terminal-style readouts: fixed-width key, colored value. */
fun Context.kv(key: String, value: CharSequence, @AttrRes valueColor: Int, onClick: (() -> Unit)? = null) =
    LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        minimumHeight = dp(44)
        addView(styled(key, R.style.TextAppearance_Gw_Data).apply {
            setTextColor(attrColor(com.google.android.material.R.attr.colorOnSurfaceVariant))
        }, LinearLayout.LayoutParams(dp(96), WRAP))
        addView(styled(value, R.style.TextAppearance_Gw_Data).apply { setTextColor(attrColor(valueColor)) },
            LinearLayout.LayoutParams(0, WRAP, 1f))
        if (onClick != null) {
            isClickable = true
            isFocusable = true
            setOnClickListener { onClick() }
            val tv = TypedValue()
            context.theme.resolveAttribute(android.R.attr.selectableItemBackground, tv, true)
            foreground = androidx.appcompat.content.res.AppCompatResources.getDrawable(context, tv.resourceId)
        }
    }

/**
 * Updates a kv() row in place. Screens that refresh every second call this instead of
 * rebuilding rows, so a refresh allocates no views and triggers no re-inflation.
 * Skips the work entirely when nothing changed.
 */
fun LinearLayout.setKv(value: CharSequence, @AttrRes valueColor: Int) {
    val tv = getChildAt(1) as TextView
    if (tv.text.toString() != value.toString()) tv.text = value
    val c = attrColor(valueColor)
    if (tv.currentTextColor != c) tv.setTextColor(c)
}

/** "just now" under a minute, else "5 minutes ago", "2 days ago"... */
fun Context.ago(t: Long): CharSequence {
    val now = System.currentTimeMillis()
    return if (now - t < 60_000) getString(R.string.apps_just_now)
    else android.text.format.DateUtils.getRelativeTimeSpanString(t, now, android.text.format.DateUtils.MINUTE_IN_MILLIS)
}

fun Context.divider() = View(this).apply {
    setBackgroundColor(attrColor(com.google.android.material.R.attr.colorOutlineVariant))
    layoutParams = LinearLayout.LayoutParams(MATCH, 1).apply { marginStart = dp(56) }
}
