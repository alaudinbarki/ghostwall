package app.ghostwall.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.GeneralSecurityException

class VaultCryptoTest {
    private val master = VaultCrypto.randomKey()
    private val fast = 100_000 // fewer rounds keeps tests quick; the app uses 600,000

    private fun enc(data: ByteArray, key: ByteArray = master) =
        ByteArrayOutputStream().also { VaultCrypto.encrypt(key, ByteArrayInputStream(data), it) }.toByteArray()

    private fun dec(blob: ByteArray, key: ByteArray = master) =
        ByteArrayOutputStream().also { VaultCrypto.decrypt(key, ByteArrayInputStream(blob), it) }.toByteArray()

    @Test fun roundTripsSmallEmptyAndMultiChunk() {
        for (size in intArrayOf(0, 1, 5000, VaultCrypto.CHUNK, VaultCrypto.CHUNK + 1, 3 * VaultCrypto.CHUNK + 77)) {
            val data = ByteArray(size) { (it * 31).toByte() }
            assertArrayEquals("size $size", data, dec(enc(data)))
        }
    }

    @Test fun ciphertextLooksRandomAndDiffersEachTime() {
        val data = ByteArray(1000) { 7 }
        val a = enc(data); val b = enc(data)
        assertFalse(a.contentEquals(b)) // fresh salt and nonce prefix per file
        assertFalse(a.toList().windowed(16).any { w -> w.all { it == 7.toByte() } })
    }

    @Test fun wrongKeyFails() {
        val blob = enc(ByteArray(100))
        assertTrue(runCatching { dec(blob, VaultCrypto.randomKey()) }.exceptionOrNull() is GeneralSecurityException)
    }

    @Test fun anyBitFlipIsDetected() {
        val blob = enc(ByteArray(2 * VaultCrypto.CHUNK + 10) { it.toByte() })
        for (pos in intArrayOf(0, 10, 50, 43 + 5, blob.size / 2, blob.size - 1)) {
            val t = blob.copyOf(); t[pos] = (t[pos].toInt() xor 1).toByte()
            assertTrue("flip at $pos", runCatching { dec(t) }.isFailure)
        }
    }

    @Test fun truncationAndChunkReorderingAreDetected() {
        val data = ByteArray(3 * VaultCrypto.CHUNK) { it.toByte() }
        val blob = enc(data)
        val headerLen = 4 + 32 + 7
        val chunk = VaultCrypto.CHUNK + 16
        // Drop the last whole chunk: the new last chunk lacks the "last" flag -> fails.
        assertTrue(runCatching { dec(blob.copyOf(headerLen + 2 * chunk)) }.isFailure)
        // Swap chunk 0 and 1.
        val sw = blob.copyOf()
        System.arraycopy(blob, headerLen + chunk, sw, headerLen, chunk)
        System.arraycopy(blob, headerLen, sw, headerLen + chunk, chunk)
        assertTrue(runCatching { dec(sw) }.isFailure)
        // Cut mid-chunk.
        assertTrue(runCatching { dec(blob.copyOf(blob.size - 5)) }.isFailure)
    }

    @Test fun masterKeyWrapping() {
        val record = VaultCrypto.wrapMaster(master, "correct horse".toCharArray(), fast)
        assertArrayEquals(master, VaultCrypto.unwrapMaster(record, "correct horse".toCharArray()))
        assertTrue(runCatching { VaultCrypto.unwrapMaster(record, "wrong".toCharArray()) }.exceptionOrNull() is VaultCrypto.WrongPassphrase)
        val t = record.copyOf(); t[t.size - 1] = (t[t.size - 1].toInt() xor 1).toByte()
        assertTrue(runCatching { VaultCrypto.unwrapMaster(t, "correct horse".toCharArray()) }.isFailure)
    }

    @Test fun hkdfMatchesRfc5869TestCase1() {
        // RFC 5869 Appendix A.1
        val ikm = ByteArray(22) { 0x0b }
        val salt = ByteArray(13) { it.toByte() }
        val info = ByteArray(10) { (0xf0 + it).toByte() }
        val okm = VaultCrypto.hkdf(ikm, salt, info, 42)
        assertEquals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
            KeyAttestation.hex(okm))
    }

    @Test fun lockoutGrows() {
        assertEquals(0, VaultCrypto.lockoutSeconds(2))
        assertEquals(5, VaultCrypto.lockoutSeconds(3))
        assertEquals(10, VaultCrypto.lockoutSeconds(4))
        assertEquals(3600, VaultCrypto.lockoutSeconds(50))
    }
}
