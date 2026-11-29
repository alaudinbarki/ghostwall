package app.ghostwall

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.ghostwall.core.VaultCrypto
import app.ghostwall.vault.Vault
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * Runs the real vault on a device: AndroidKeyStore key, PBKDF2, file encryption and storage.
 * Needs a device with a screen lock set and currently unlocked.
 */
@RunWith(AndroidJUnit4::class)
class VaultDeviceTest {
    private val ctx = InstrumentationRegistry.getInstrumentation().targetContext
    private val pass = "tulip-cable-river-7"
    private val secret = "Bank PIN 4071 SECRETWORD"

    @Test fun fullVaultLifecycleOnRealKeystore() {
        Vault.erase(ctx)
        assertFalse(Vault.exists(ctx))

        Vault.create(ctx, pass.toCharArray())
        assertTrue(Vault.isOpen())
        Vault.addNote(ctx, "Bank", secret)

        Vault.lock()
        assertFalse(Vault.isOpen())

        // A wrong passphrase is rejected and counted.
        val wrong = runCatching { Vault.unlock(ctx, "not-the-passphrase".toCharArray()) }.exceptionOrNull()
        assertTrue("wrong passphrase must be rejected, got $wrong", wrong is VaultCrypto.WrongPassphrase)
        assertFalse(Vault.isOpen())

        // The right one opens it and the note decrypts intact.
        Vault.unlock(ctx, pass.toCharArray())
        val entry = Vault.entries().single()
        assertEquals("Bank.txt", entry.name)
        assertEquals(secret, String(Vault.read(ctx, entry)))

        // Nothing readable on disk: neither the note nor its name.
        val files = File(ctx.noBackupFilesDir, "vault").walk().filter { it.isFile }.toList()
        assertTrue(files.size >= 3)
        for (f in files) {
            val raw = String(f.readBytes(), Charsets.ISO_8859_1)
            assertFalse("plaintext found in ${f.name}", raw.contains("SECRETWORD") || raw.contains("Bank"))
        }

        // Changing the passphrase keeps the data; the old one stops working.
        Vault.lock()
        Vault.changePassphrase(ctx, pass.toCharArray(), "new-pass-phrase-9".toCharArray())
        assertTrue(runCatching { Vault.unlock(ctx, pass.toCharArray()) }.exceptionOrNull() is VaultCrypto.WrongPassphrase)
        Vault.unlock(ctx, "new-pass-phrase-9".toCharArray())
        assertEquals(secret, String(Vault.read(ctx, Vault.entries().single())))

        // Erase destroys everything, including the hardware key.
        Vault.erase(ctx)
        assertFalse(Vault.exists(ctx))
        assertFalse(Vault.isOpen())
    }
}
