package app.ghostwall.core

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * The vault's cryptography, kept free of Android so it is unit tested.
 *
 * - The vault has one random 256-bit master key. It is stored only wrapped: AES-GCM under a key
 *   stretched from the passphrase with PBKDF2-HMAC-SHA256 (600,000 rounds by default). The Android
 *   layer wraps that again with a key held in the phone's secure hardware.
 * - Each file gets its own key, derived with HKDF-SHA256 from the master key and a random salt.
 * - Files are encrypted in 64 KB chunks with AES-256-GCM using the STREAM construction: every
 *   chunk's nonce carries its index and a "last chunk" flag, so reordering, dropping, duplicating
 *   or truncating chunks makes decryption fail. Memory use stays flat for any file size.
 */
object VaultCrypto {
    private val MAGIC = byteArrayOf('G'.code.toByte(), 'W'.code.toByte(), 'V'.code.toByte(), '1'.code.toByte())
    const val CHUNK = 64 * 1024
    private const val TAG_BYTES = 16
    private const val SALT_BYTES = 32
    private const val PREFIX_BYTES = 7
    const val DEFAULT_ITERATIONS = 600_000
    private val rng = SecureRandom()

    fun randomKey(): ByteArray = ByteArray(32).also { rng.nextBytes(it) }

    // --- master key wrapping ---

    /** Stretched key from a passphrase. Slow on purpose. */
    fun passphraseKey(passphrase: CharArray, salt: ByteArray, iterations: Int): ByteArray {
        val spec = PBEKeySpec(passphrase, salt, iterations, 256)
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    /** Wrapped master key record: version, iterations, salt, nonce, ciphertext+tag. */
    fun wrapMaster(master: ByteArray, passphrase: CharArray, iterations: Int = DEFAULT_ITERATIONS): ByteArray {
        val salt = ByteArray(SALT_BYTES).also { rng.nextBytes(it) }
        val kek = passphraseKey(passphrase, salt, iterations)
        try {
            val nonce = ByteArray(12).also { rng.nextBytes(it) }
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(kek, "AES"), GCMParameterSpec(128, nonce))
            c.updateAAD(MAGIC)
            val ct = c.doFinal(master)
            return ByteArrayOutputStream().apply {
                write(1); writeInt(this, iterations); write(salt); write(nonce); write(ct)
            }.toByteArray()
        } finally {
            kek.fill(0)
        }
    }

    /** Returns the master key, or throws [WrongPassphrase] (a wrong passphrase fails the GCM tag). */
    fun unwrapMaster(record: ByteArray, passphrase: CharArray): ByteArray {
        require(record.size == 1 + 4 + SALT_BYTES + 12 + 32 + TAG_BYTES && record[0].toInt() == 1) { "Unknown vault key format" }
        val iterations = readInt(record, 1)
        require(iterations in 100_000..10_000_000) { "Bad iteration count" }
        val salt = record.copyOfRange(5, 5 + SALT_BYTES)
        val nonce = record.copyOfRange(5 + SALT_BYTES, 5 + SALT_BYTES + 12)
        val ct = record.copyOfRange(5 + SALT_BYTES + 12, record.size)
        val kek = passphraseKey(passphrase, salt, iterations)
        try {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, SecretKeySpec(kek, "AES"), GCMParameterSpec(128, nonce))
            c.updateAAD(MAGIC)
            return c.doFinal(ct)
        } catch (e: AEADBadTagException) {
            throw WrongPassphrase()
        } finally {
            kek.fill(0)
        }
    }

    class WrongPassphrase : GeneralSecurityException("Wrong passphrase")

    // --- HKDF-SHA256 (RFC 5869), for per-file keys ---

    fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int = 32): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(salt, "HmacSHA256"))
        val prk = mac.doFinal(ikm)
        mac.init(SecretKeySpec(prk, "HmacSHA256"))
        val out = ByteArray(length)
        var t = ByteArray(0)
        var pos = 0
        var i = 1
        while (pos < length) {
            mac.update(t); mac.update(info); mac.update(i.toByte())
            t = mac.doFinal()
            val n = minOf(t.size, length - pos)
            System.arraycopy(t, 0, out, pos, n)
            pos += n; i++
        }
        prk.fill(0)
        return out
    }

    // --- streaming file encryption ---

    private val INFO = "ghostwall-vault-file-v1".toByteArray()

    /** Encrypts everything from [input] into [output]. Returns plaintext bytes written. */
    fun encrypt(master: ByteArray, input: InputStream, output: OutputStream): Long {
        val salt = ByteArray(SALT_BYTES).also { rng.nextBytes(it) }
        val prefix = ByteArray(PREFIX_BYTES).also { rng.nextBytes(it) }
        val key = hkdf(master, salt, INFO)
        try {
            output.write(MAGIC); output.write(salt); output.write(prefix)
            val header = MAGIC + salt + prefix
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            val k = SecretKeySpec(key, "AES")
            val buf = ByteArray(CHUNK)
            var next = ByteArray(CHUNK)
            var len = readFully(input, buf)
            var index = 0
            var total = 0L
            while (true) {
                // Read ahead one chunk so we know whether the current one is the last.
                val nextLen = if (len == CHUNK) readFully(input, next) else 0
                val last = nextLen == 0
                c.init(Cipher.ENCRYPT_MODE, k, GCMParameterSpec(128, nonce(prefix, index, last)))
                c.updateAAD(header)
                output.write(c.doFinal(buf, 0, len))
                total += len
                if (last) break
                val tmp = buf.copyOf(); System.arraycopy(next, 0, buf, 0, nextLen); next = tmp
                len = nextLen
                index++
                check(index >= 0) { "File too large" }
            }
            return total
        } finally {
            key.fill(0)
        }
    }

    /** Decrypts [input] into [output]; throws on any tampering, truncation or wrong key. */
    fun decrypt(master: ByteArray, input: InputStream, output: OutputStream): Long {
        val din = DataInputStream(input)
        val magic = ByteArray(4); din.readFully(magic)
        if (!magic.contentEquals(MAGIC)) throw GeneralSecurityException("Not a vault file")
        val salt = ByteArray(SALT_BYTES); din.readFully(salt)
        val prefix = ByteArray(PREFIX_BYTES); din.readFully(prefix)
        val header = MAGIC + salt + prefix
        val key = hkdf(master, salt, INFO)
        try {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            val k = SecretKeySpec(key, "AES")
            val cbuf = ByteArray(CHUNK + TAG_BYTES)
            val nbuf = ByteArray(CHUNK + TAG_BYTES)
            var len = readFully(din, cbuf)
            if (len < TAG_BYTES) throw GeneralSecurityException("Vault file is truncated")
            var index = 0
            var total = 0L
            while (true) {
                val nextLen = if (len == cbuf.size) readFully(din, nbuf) else 0
                val last = nextLen == 0
                c.init(Cipher.DECRYPT_MODE, k, GCMParameterSpec(128, nonce(prefix, index, last)))
                c.updateAAD(header)
                val plain = try { c.doFinal(cbuf, 0, len) } catch (e: AEADBadTagException) {
                    throw GeneralSecurityException("Vault file was changed or cut short")
                }
                output.write(plain)
                total += plain.size
                if (last) break
                if (nextLen < TAG_BYTES) throw GeneralSecurityException("Vault file is truncated")
                System.arraycopy(nbuf, 0, cbuf, 0, nextLen)
                len = nextLen
                index++
            }
            return total
        } finally {
            key.fill(0)
        }
    }

    private fun nonce(prefix: ByteArray, index: Int, last: Boolean): ByteArray {
        val n = ByteArray(12)
        System.arraycopy(prefix, 0, n, 0, PREFIX_BYTES)
        n[7] = (index ushr 24).toByte(); n[8] = (index ushr 16).toByte(); n[9] = (index ushr 8).toByte(); n[10] = index.toByte()
        n[11] = if (last) 1 else 0
        return n
    }

    private fun readFully(input: InputStream, buf: ByteArray): Int {
        var n = 0
        while (n < buf.size) {
            val r = try { input.read(buf, n, buf.size - n) } catch (e: EOFException) { -1 }
            if (r < 0) break
            n += r
        }
        return n
    }

    private fun writeInt(out: ByteArrayOutputStream, v: Int) {
        out.write(v ushr 24); out.write(v ushr 16); out.write(v ushr 8); out.write(v)
    }

    private fun readInt(b: ByteArray, o: Int) =
        ((b[o].toInt() and 0xFF) shl 24) or ((b[o + 1].toInt() and 0xFF) shl 16) or ((b[o + 2].toInt() and 0xFF) shl 8) or (b[o + 3].toInt() and 0xFF)

    /** Delay before the next unlock attempt after [failures] wrong passphrases (seconds). */
    fun lockoutSeconds(failures: Int): Long = when {
        failures < 3 -> 0
        else -> minOf(3600L, 5L shl minOf(failures - 3, 20)) // 5 s, 10 s, 20 s ... capped at 1 hour
    }
}
