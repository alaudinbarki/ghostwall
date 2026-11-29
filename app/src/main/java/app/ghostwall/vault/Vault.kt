package app.ghostwall.vault

import android.content.Context
import android.net.Uri
import android.os.Build
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import app.ghostwall.core.KeyAttestation
import app.ghostwall.core.VaultCrypto
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The encrypted vault.
 *
 * Two locks guard the master key: the passphrase (PBKDF2, 600,000 rounds) and a key inside the
 * phone's secure hardware that never leaves it and only works while the phone is unlocked. So
 * vault files copied off the phone are useless without this exact phone, and the passphrase
 * can't be guessed offline. Wrong guesses on the phone are slowed down (5 s, 10 s, 20 s ... 1 h).
 *
 * Everything lives in app-private, never-backed-up storage. File names and the file list are
 * encrypted too. The master key exists in memory only while the vault is open.
 */
object Vault {
    class Entry(val id: String, val name: String, val size: Long, val mime: String, val added: Long)

    private const val KS_ALIAS = "ghostwall-vault"
    private val rng = SecureRandom()

    @Volatile private var master: ByteArray? = null
    private var index: MutableList<Entry> = mutableListOf()
    /** Set before opening the file picker so leaving the screen for it doesn't lock the vault. */
    @Volatile var stayOpenOnce = false

    private fun dir(ctx: Context) = File(ctx.noBackupFilesDir, "vault").apply { mkdirs() }
    private fun keyFile(ctx: Context) = File(dir(ctx), "key.bin")
    private fun indexFile(ctx: Context) = File(dir(ctx), "index.gwv")
    private fun blob(ctx: Context, id: String) = File(dir(ctx), "$id.gwv")
    private fun state(ctx: Context) = ctx.getSharedPreferences("vault", Context.MODE_PRIVATE)

    fun exists(ctx: Context) = keyFile(ctx).isFile
    fun isOpen() = master != null
    fun entries(): List<Entry> = synchronized(this) { index.sortedByDescending { it.added } }

    // --- hardware key ---

    private fun hardwareKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(KS_ALIAS, null) as? SecretKey)?.let { return it }
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(KS_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .apply {
                if (Build.VERSION.SDK_INT >= 28) {
                    setUnlockedDeviceRequired(true) // unusable while the phone is locked
                    if (strongBox) setIsStrongBoxBacked(true)
                }
            }.build()
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        return runCatching { kg.init(spec(true)); kg.generateKey() }
            .getOrElse { kg.init(spec(false)); kg.generateKey() }
    }

    private fun hwWrap(data: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, hardwareKey())
        val ct = c.doFinal(data)
        return byteArrayOf(1, c.iv.size.toByte()) + c.iv + ct
    }

    private fun hwUnwrap(blob: ByteArray): ByteArray {
        require(blob[0].toInt() == 1) { "Unknown vault key format" }
        val ivLen = blob[1].toInt()
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, hardwareKey(), GCMParameterSpec(128, blob, 2, ivLen))
        return c.doFinal(blob, 2 + ivLen, blob.size - 2 - ivLen)
    }

    // --- lifecycle ---

    /** Creates a new vault. Slow (key stretching): call off the main thread. */
    fun create(ctx: Context, passphrase: CharArray) {
        check(!exists(ctx)) { "A vault already exists" }
        val m = VaultCrypto.randomKey()
        val record = VaultCrypto.wrapMaster(m, passphrase)
        atomicWrite(keyFile(ctx), hwWrap(record))
        synchronized(this) { master = m; index = mutableListOf(); saveIndex(ctx) }
        state(ctx).edit().putInt("fails", 0).apply()
    }

    /** Seconds the user must still wait before trying again (0 = may try now). */
    fun waitSeconds(ctx: Context): Long {
        val until = state(ctx).getLong("until", 0)
        return ((until - System.currentTimeMillis()) / 1000).coerceAtLeast(0)
    }

    /** Opens the vault. Throws [VaultCrypto.WrongPassphrase] on a wrong guess. Off the main thread. */
    fun unlock(ctx: Context, passphrase: CharArray) {
        check(waitSeconds(ctx) == 0L) { "Too many attempts. Wait ${waitSeconds(ctx)} s." }
        val record = hwUnwrap(keyFile(ctx).readBytes())
        val m = try {
            VaultCrypto.unwrapMaster(record, passphrase)
        } catch (e: VaultCrypto.WrongPassphrase) {
            val fails = state(ctx).getInt("fails", 0) + 1
            state(ctx).edit().putInt("fails", fails)
                .putLong("until", System.currentTimeMillis() + VaultCrypto.lockoutSeconds(fails) * 1000).apply()
            throw e
        }
        state(ctx).edit().putInt("fails", 0).putLong("until", 0).apply()
        synchronized(this) { master = m; index = loadIndex(ctx, m) }
    }

    /** Forgets the key. Files stay encrypted on disk. */
    fun lock() = synchronized(this) {
        master?.fill(0)
        master = null
        index = mutableListOf()
    }

    fun changePassphrase(ctx: Context, old: CharArray, new: CharArray) {
        val m = VaultCrypto.unwrapMaster(hwUnwrap(keyFile(ctx).readBytes()), old)
        atomicWrite(keyFile(ctx), hwWrap(VaultCrypto.wrapMaster(m, new)))
        m.fill(0)
    }

    /** Destroys the vault: files and the hardware key. Nothing can be recovered afterwards. */
    fun erase(ctx: Context) {
        lock()
        dir(ctx).listFiles()?.forEach { it.delete() }
        runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(KS_ALIAS) }
        state(ctx).edit().clear().apply()
    }

    private fun key(): ByteArray = master ?: error("The vault is locked")

    // --- files ---

    /** Encrypts a picked file into the vault. Returns its entry. Off the main thread. */
    fun add(ctx: Context, uri: Uri): Entry {
        val cr = ctx.contentResolver
        var name = "file"
        cr.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0)?.let { name = it }
        }
        val mime = cr.getType(uri) ?: "application/octet-stream"
        val id = KeyAttestation.hex(ByteArray(12).also { rng.nextBytes(it) })
        val tmp = File(dir(ctx), "$id.tmp")
        val size = cr.openInputStream(uri)!!.use { input -> tmp.outputStream().use { VaultCrypto.encrypt(key(), input, it) } }
        check(tmp.renameTo(blob(ctx, id))) { "Could not save" }
        val e = Entry(id, name, size, mime, System.currentTimeMillis())
        synchronized(this) { index.add(e); saveIndex(ctx) }
        return e
    }

    /** Stores a private text note. */
    fun addNote(ctx: Context, title: String, text: String): Entry {
        val id = KeyAttestation.hex(ByteArray(12).also { rng.nextBytes(it) })
        val bytes = text.toByteArray()
        blob(ctx, id).outputStream().use { VaultCrypto.encrypt(key(), ByteArrayInputStream(bytes), it) }
        bytes.fill(0)
        val e = Entry(id, "$title.txt", text.length.toLong(), "text/plain", System.currentTimeMillis())
        synchronized(this) { index.add(e); saveIndex(ctx) }
        return e
    }

    /** Decrypts a file into memory (for viewing small files). */
    fun read(ctx: Context, e: Entry): ByteArray =
        ByteArrayOutputStream().also { out -> blob(ctx, e.id).inputStream().use { VaultCrypto.decrypt(key(), it, out) } }.toByteArray()

    /** Decrypts a file out of the vault to a place the user picked. */
    fun export(ctx: Context, e: Entry, to: Uri) {
        ctx.contentResolver.openOutputStream(to, "w")!!.use { out ->
            blob(ctx, e.id).inputStream().use { VaultCrypto.decrypt(key(), it, out) }
        }
    }

    fun delete(ctx: Context, e: Entry) {
        blob(ctx, e.id).delete()
        synchronized(this) { index.removeAll { it.id == e.id }; saveIndex(ctx) }
    }

    /** Tries to delete the original after import. Works when the file's app allows it. */
    fun deleteOriginal(ctx: Context, uri: Uri): Boolean =
        runCatching { DocumentsContract.deleteDocument(ctx.contentResolver, uri) }.getOrDefault(false)

    // --- encrypted index ---

    private fun saveIndex(ctx: Context) {
        val text = index.joinToString("\n") { e ->
            listOf(e.id, e.size.toString(), e.added.toString(), b64(e.mime), b64(e.name)).joinToString("\t")
        }.toByteArray()
        val out = ByteArrayOutputStream()
        VaultCrypto.encrypt(key(), ByteArrayInputStream(text), out)
        text.fill(0)
        atomicWrite(indexFile(ctx), out.toByteArray())
    }

    private fun loadIndex(ctx: Context, m: ByteArray): MutableList<Entry> {
        val f = indexFile(ctx)
        if (!f.isFile) return mutableListOf()
        val plain = ByteArrayOutputStream().also { out -> f.inputStream().use { VaultCrypto.decrypt(m, it, out) } }.toByteArray()
        val list = String(plain).lineSequence().filter { it.isNotBlank() }.mapNotNull { line ->
            val p = line.split('\t')
            if (p.size < 5) null else Entry(p[0], p[1].toLong(), p[2].toLong(), unb64(p[3]), unb64(p[4]))
        }.toMutableList()
        plain.fill(0)
        return list
    }

    private fun Entry(id: String, size: Long, added: Long, mime: String, name: String) = Entry(id, name, size, mime, added)

    private fun b64(s: String) = Base64.encodeToString(s.toByteArray(), Base64.NO_WRAP)
    private fun unb64(s: String) = String(Base64.decode(s, Base64.NO_WRAP))

    private fun atomicWrite(f: File, bytes: ByteArray) {
        val tmp = File(f.path + ".tmp")
        tmp.writeBytes(bytes)
        check(tmp.renameTo(f)) { "Could not save ${f.name}" }
    }
}
