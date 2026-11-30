package app.ghostwall.ui

import android.graphics.BitmapFactory
import android.text.InputType
import android.text.format.DateUtils
import android.view.View
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.inputmethod.EditorInfo
import android.widget.ImageView
import android.widget.LinearLayout
import app.ghostwall.Bg
import app.ghostwall.MainActivity
import app.ghostwall.R
import app.ghostwall.core.Fmt
import app.ghostwall.core.VaultCrypto
import app.ghostwall.vault.Vault
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import com.google.android.material.R as M

class VaultScreen(a: MainActivity) : Screen(a) {
    private val scroll = a.scrollColumn()
    override val root: View = scroll.first
    private val col = scroll.second
    private var busy = false

    init {
        // Ignore taps while another app draws on top (tap-jacking / fake-overlay attacks).
        root.filterTouchesWhenObscured = true
    }

    override fun onShow() {
        // No screenshots, screen recording or recent-apps preview while the vault is on screen.
        a.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        render()
    }

    override fun onHide() {
        a.protectWindow() // back to the app-wide screenshot setting
        // Leaving the vault locks it, except for a trip to the file picker we started ourselves.
        if (Vault.stayOpenOnce) Vault.stayOpenOnce = false else Vault.lock()
    }

    private fun passField(hint: Int) = TextInputLayout(a, null, M.attr.textInputOutlinedStyle).apply {
        this.hint = a.getString(hint)
        endIconMode = TextInputLayout.END_ICON_PASSWORD_TOGGLE
        val edit = TextInputEditText(context).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            // Incognito keyboard: it must not learn or suggest the passphrase.
            imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        addView(edit)
        // Set after addView: TextInputLayout installs its own accessibility delegate when the field
        // is added and would replace ours.
        maskForAccessibility(edit, a.getString(hint))
        layoutParams = LinearLayout.LayoutParams(MATCH, WRAP).apply { setMargins(a.dp(16), a.dp(8), a.dp(16), 0) }
    }


    /**
     * Accessibility services (the tool banking trojans abuse) can otherwise read a password field's
     * text. Report only dots; screen readers still hear the hint and how many characters there are.
     */
    private fun maskForAccessibility(edit: android.widget.EditText, hint: String) {
        edit.accessibilityDelegate = object : View.AccessibilityDelegate() {
            override fun onInitializeAccessibilityNodeInfo(host: View, info: AccessibilityNodeInfo) {
                super.onInitializeAccessibilityNodeInfo(host, info)
                info.isPassword = true
                info.text = "•".repeat(edit.length())
                info.hintText = hint
            }
            override fun onInitializeAccessibilityEvent(host: View, event: AccessibilityEvent) {
                super.onInitializeAccessibilityEvent(host, event)
                event.isPassword = true
                event.text.clear()
                event.beforeText = null
            }
            override fun onPopulateAccessibilityEvent(host: View, event: AccessibilityEvent) {
                event.isPassword = true
                event.text.clear()
            }
        }
    }

    private fun TextInputLayout.chars(): CharArray {
        val e = editText!!.text!!
        return CharArray(e.length) { e[it] }
    }

    private fun render() {
        col.removeAllViews()
        col.addView(a.section(a.getString(R.string.vault_section)))
        when {
            !Vault.exists(a) -> renderCreate()
            !Vault.isOpen() -> renderLocked()
            else -> renderOpen()
        }
    }

    private fun renderCreate() {
        col.addView(a.prose(a.getString(R.string.vault_intro)))
        // The vault's hardware key only works on a phone with a screen lock (it is unusable while
        // the phone is locked, which means nothing without a lock). Ask for one first.
        if (!a.getSystemService(android.app.KeyguardManager::class.java).isDeviceSecure) {
            col.addView(a.infoRow(R.drawable.ic_warning, M.attr.colorTertiary, a.getString(R.string.vault_need_lock),
                a.getString(R.string.vault_need_lock_detail), a.getString(R.string.status_open)) {
                a.openSettings(android.provider.Settings.ACTION_SECURITY_SETTINGS)
            })
            return
        }
        val p1 = passField(R.string.vault_new_pass)
        val p2 = passField(R.string.vault_repeat_pass)
        col.addView(p1); col.addView(p2)
        col.addView(a.prose(a.getString(R.string.vault_pass_hint)).apply { setPadding(a.dp(16), a.dp(8), a.dp(16), a.dp(8)) })
        col.addView(a.buttonRow(a.button(a.getString(R.string.vault_create)) {
            val x = p1.chars(); val y = p2.chars()
            when {
                x.size < 8 -> a.snack(a.getString(R.string.vault_too_short))
                !x.contentEquals(y) -> a.snack(a.getString(R.string.vault_mismatch))
                else -> work({ Vault.create(a, x) }, R.string.vault_creating) { a.snack(a.getString(R.string.vault_created)) }
            }
            y.fill(' ')
        }))
    }

    private fun renderLocked() {
        val wait = Vault.waitSeconds(a)
        col.addView(a.prose(a.getString(if (wait > 0) R.string.vault_locked_wait else R.string.vault_locked).format(wait)))
        val p = passField(R.string.vault_pass)
        col.addView(p)
        col.addView(a.buttonRow(a.button(a.getString(R.string.vault_unlock)) {
            val x = p.chars()
            work({ Vault.unlock(a, x) }, R.string.vault_unlocking, onError = { e ->
                a.snack(if (e is VaultCrypto.WrongPassphrase) a.getString(R.string.vault_wrong, Vault.waitSeconds(a))
                    else a.getString(R.string.vault_error, e.message))
            }) {}
        }))
        col.addView(a.section(a.getString(R.string.vault_how_title)))
        col.addView(a.prose(a.getString(R.string.vault_how)))
    }

    private fun renderOpen() {
        val list = Vault.entries()
        col.addView(a.prose(a.getString(R.string.vault_open_hint, list.size)))
        col.addView(a.buttonRow(
            a.button(a.getString(R.string.vault_add)) { addFile() },
            a.button(a.getString(R.string.vault_note), TONAL) { newNote() },
            a.button(a.getString(R.string.vault_lock), TEXT_BTN) { Vault.lock(); render() },
        ))
        if (list.isEmpty()) col.addView(a.prose(a.getString(R.string.vault_empty)))
        list.forEachIndexed { i, e ->
            if (i > 0) col.addView(a.divider())
            val icon = when {
                e.mime.startsWith("image/") -> R.drawable.ic_photo_camera
                e.mime.startsWith("text/") -> R.drawable.ic_terminal
                else -> R.drawable.ic_lock
            }
            val when_ = DateUtils.getRelativeTimeSpanString(e.added, System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS)
            val row = a.infoRow(icon, M.attr.colorPrimary, e.name, "${Fmt.bytes(e.size)} · $when_", a.getString(R.string.vault_open)) { open(e) }
            row.setOnClickListener { actions(e) }
            col.addView(row)
        }
        col.addView(a.section(a.getString(R.string.vault_how_title)))
        col.addView(a.prose(a.getString(R.string.vault_how)))
        col.addView(a.buttonRow(a.button(a.getString(R.string.vault_erase), TEXT_BTN) { confirmErase() }))
    }

    private fun addFile() {
        Vault.stayOpenOnce = true
        a.pickFile { uri ->
            work({ Vault.add(a, uri) }, R.string.vault_encrypting) { e ->
                MaterialAlertDialogBuilder(a)
                    .setTitle(a.getString(R.string.vault_added, e.name))
                    .setMessage(a.getString(R.string.vault_delete_original_q))
                    .setPositiveButton(a.getString(R.string.vault_delete_original)) { _, _ ->
                        a.snack(a.getString(if (Vault.deleteOriginal(a, uri)) R.string.vault_original_deleted else R.string.vault_original_kept))
                    }
                    .setNegativeButton(a.getString(R.string.vault_keep_original), null)
                    .show()
            }
        }
    }

    private fun newNote() {
        val title = TextInputLayout(a, null, M.attr.textInputOutlinedStyle).apply {
            hint = a.getString(R.string.vault_note_title)
            addView(TextInputEditText(context).apply { imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING })
        }
        val body = TextInputLayout(a, null, M.attr.textInputOutlinedStyle).apply {
            hint = a.getString(R.string.vault_note_text)
            addView(TextInputEditText(context).apply {
                minLines = 4
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            })
        }
        val box = a.column().apply { setPadding(a.dp(8), a.dp(8), a.dp(8), 0); addView(title); addView(body) }
        MaterialAlertDialogBuilder(a).setTitle(a.getString(R.string.vault_note)).setView(box)
            .setPositiveButton(a.getString(R.string.vault_save)) { _, _ ->
                val t = title.editText!!.text.toString().ifBlank { a.getString(R.string.vault_note_default) }
                val b = body.editText!!.text.toString()
                work({ Vault.addNote(a, t, b) }, R.string.vault_encrypting) { a.snack(a.getString(R.string.vault_saved)) }
            }
            .setNegativeButton(android.R.string.cancel, null).show()
    }

    private fun actions(e: Vault.Entry) {
        MaterialAlertDialogBuilder(a).setTitle(e.name)
            .setItems(arrayOf(a.getString(R.string.vault_open), a.getString(R.string.vault_export), a.getString(R.string.vault_delete))) { _, which ->
                when (which) {
                    0 -> open(e)
                    1 -> { Vault.stayOpenOnce = true; a.saveFile(e.name) { uri ->
                        work({ Vault.export(a, e, uri) }, R.string.vault_decrypting) { a.snack(a.getString(R.string.vault_exported)) } } }
                    2 -> MaterialAlertDialogBuilder(a).setTitle(a.getString(R.string.vault_delete_q, e.name))
                        .setPositiveButton(a.getString(R.string.vault_delete)) { _, _ -> Vault.delete(a, e); render() }
                        .setNegativeButton(android.R.string.cancel, null).show()
                }
            }.show()
    }

    /** Images and text open inside Ghostwall (never written out unencrypted); other types export. */
    private fun open(e: Vault.Entry) {
        val viewable = e.mime.startsWith("image/") || e.mime.startsWith("text/")
        if (!viewable || e.size > 30L * 1024 * 1024) { actions(e); return }
        work({ Vault.read(a, e) }, R.string.vault_decrypting) { bytes ->
            val sheet = BottomSheetDialog(a)
            sheet.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            val (sv, c) = a.scrollColumn()
            c.setPadding(a.dp(16), a.dp(16), a.dp(16), a.dp(24))
            c.addView(a.text(e.name, M.attr.textAppearanceTitleMedium))
            if (e.mime.startsWith("image/")) {
                val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
                var sample = 1
                while (opts.outWidth / sample > 2048 || opts.outHeight / sample > 2048) sample *= 2
                val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, BitmapFactory.Options().apply { inSampleSize = sample })
                c.addView(ImageView(a).apply { setImageBitmap(bmp); adjustViewBounds = true },
                    LinearLayout.LayoutParams(MATCH, WRAP).apply { topMargin = a.dp(12) })
            } else {
                c.addView(a.text(String(bytes)).apply { setTextIsSelectable(true); setPadding(0, a.dp(12), 0, 0) })
            }
            bytes.fill(0)
            sheet.setContentView(sv)
            sheet.show()
        }
    }

    private fun confirmErase() {
        MaterialAlertDialogBuilder(a).setTitle(a.getString(R.string.vault_erase_q)).setMessage(a.getString(R.string.vault_erase_detail))
            .setPositiveButton(a.getString(R.string.vault_erase)) { _, _ -> Vault.erase(a); render() }
            .setNegativeButton(android.R.string.cancel, null).show()
    }

    private fun <T> work(job: () -> T, progress: Int, onError: ((Throwable) -> Unit)? = null, done: (T) -> Unit) {
        if (busy) return
        busy = true
        a.snack(a.getString(progress))
        Bg.run(job) { r ->
            busy = false
            r.onSuccess { done(it); render() }
                .onFailure { e -> (onError ?: { a.snack(a.getString(R.string.vault_error, it.message)) })(e); render() }
        }
    }
}
