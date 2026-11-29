package app.ghostwall.audit

import android.annotation.SuppressLint
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.nfc.NfcAdapter
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import app.ghostwall.R
import app.ghostwall.core.Fmt
import app.ghostwall.core.KeyAttestation
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate

/**
 * Hardware key attestation, the same mechanism GrapheneOS's Auditor app uses.
 *
 * The phone's secure hardware (TEE or StrongBox) signs a statement about how the phone booted:
 * verified boot state, whether the bootloader is locked, the boot key and the real patch level.
 * The statement chains to a Google root key, so malware running in the OS cannot forge it,
 * unlike Build.VERSION or getprop, which any rooted OS can fake.
 *
 * Costs one key generation inside the secure hardware (~0.1-1 s), so it runs once per app
 * session on a background thread and the result is cached.
 */
object HardwareAttestation {
    /** SHA-256 of the public keys of Google's attestation roots, from
     *  developer.android.com/privacy-and-security/security-key-attestation (fetched 2026-11-28):
     *  the RSA root (all four "f92009e853b6b045" certificates share one key) and the 2025
     *  ECDSA root "Key Attestation CA1". */
    private val GOOGLE_ROOTS = setOf(
        "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec",
        "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae",
    )
    private const val ALIAS = "ghostwall-attest"

    class Result(val attestation: KeyAttestation?, val trusted: Boolean, val error: String?)

    @Volatile private var cached: Result? = null

    fun result(): Result = cached ?: attest().also { cached = it }

    private fun attest(): Result = runCatching {
        val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        kpg.initialize(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)
            .build())
        kpg.generateKeyPair()
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val chain = try {
            ks.getCertificateChain(ALIAS).map { it as X509Certificate }
        } finally {
            runCatching { ks.deleteEntry(ALIAS) }
        }
        // Each certificate must be signed by the next one; the last must sign itself.
        var signed = chain.size >= 2
        for (i in 0 until chain.size - 1) signed = signed && runCatching { chain[i].verify(chain[i + 1].publicKey) }.isSuccess
        val root = chain.last()
        signed = signed && runCatching { root.verify(root.publicKey) }.isSuccess
        val rootHash = KeyAttestation.hex(MessageDigest.getInstance("SHA-256").digest(root.publicKey.encoded))
        val ext = chain.first().getExtensionValue(KeyAttestation.OID) ?: error("no attestation extension")
        val att = KeyAttestation.parse(ext)
        val trusted = signed && rootHash in GOOGLE_ROOTS && att.challenge.contentEquals(challenge) && att.securityLevel >= 1
        Result(att, trusted, null)
    }.getOrElse { Result(null, false, it.message ?: it.javaClass.simpleName) }

    /** Adds the attestation verdict. Returns true when the hardware answer is trusted. */
    fun check(ctx: Context, out: MutableList<Check>): Boolean {
        val r = result()
        val a = r.attestation
        if (!r.trusted || a == null) {
            out += Check(Level.INFO, ctx.getString(R.string.attest_untrusted), ctx.getString(R.string.attest_untrusted_detail))
            return false
        }
        val chip = ctx.getString(if (a.securityLevel == 2) R.string.attest_strongbox else R.string.attest_tee)
        val patch = a.osPatchLevel?.takeIf { it > 0 }?.let { "%04d-%02d".format(it / 100, it % 100) } ?: "?"
        val key = a.bootKey?.let { KeyAttestation.hex(it, 8) } ?: "?"
        out += when {
            a.bootState == KeyAttestation.BootState.FAILED -> Check(Level.RISK, ctx.getString(R.string.attest_failed),
                ctx.getString(R.string.attest_failed_detail, chip))
            a.deviceLocked != true || a.bootState == KeyAttestation.BootState.UNVERIFIED -> Check(Level.RISK,
                ctx.getString(R.string.attest_unlocked), ctx.getString(R.string.attest_unlocked_detail, chip))
            a.bootState == KeyAttestation.BootState.SELF_SIGNED -> Check(Level.OK, ctx.getString(R.string.attest_custom),
                ctx.getString(R.string.attest_custom_detail, chip, patch, key))
            else -> Check(Level.OK, ctx.getString(R.string.attest_ok), ctx.getString(R.string.attest_ok_detail, chip, patch))
        }
        if (KeyAttestation.patchMismatch(a.osPatchLevel, Build.VERSION.SECURITY_PATCH)) out += Check(Level.RISK,
            ctx.getString(R.string.attest_patch_mismatch), ctx.getString(R.string.attest_patch_mismatch_detail, patch, Build.VERSION.SECURITY_PATCH))
        return true
    }
}

/**
 * GrapheneOS-inspired hardening checks: things GrapheneOS changes in the OS that a normal phone
 * can approximate in Settings. All are cheap reads (no polling, no permissions).
 */
object Hardening {
    fun checks(ctx: Context, out: MutableList<Check>) {
        advancedProtection(ctx, out)
        restart(ctx, out)
        nfc(ctx, out)
        wifi(ctx, out)
        scanning(ctx, out)
        screenTimeout(ctx, out)
    }

    /** Android 16's Advanced Protection: the closest stock Android gets to GrapheneOS defaults. */
    @SuppressLint("NewApi", "MissingPermission")
    private fun advancedProtection(ctx: Context, out: MutableList<Check>) {
        if (Build.VERSION.SDK_INT < 36) return
        val on = runCatching {
            ctx.getSystemService(android.security.advancedprotection.AdvancedProtectionManager::class.java)
                ?.isAdvancedProtectionEnabled
        }.getOrNull() ?: return
        out += if (on) Check(Level.OK, ctx.getString(R.string.harden_ap_on), ctx.getString(R.string.harden_ap_on_detail))
        else Check(Level.WARN, ctx.getString(R.string.harden_ap_off), ctx.getString(R.string.harden_ap_off_detail),
            Settings.ACTION_SECURITY_SETTINGS)
    }

    /** GrapheneOS reboots locked phones automatically; a restart puts data back "at rest". */
    private fun restart(ctx: Context, out: MutableList<Check>) {
        val up = SystemClock.elapsedRealtime()
        if (up > 72 * 3_600_000L) out += Check(Level.WARN, ctx.getString(R.string.harden_restart, Fmt.duration(up)),
            ctx.getString(R.string.harden_restart_detail))
    }

    private fun nfc(ctx: Context, out: MutableList<Check>) {
        val nfc = runCatching { NfcAdapter.getDefaultAdapter(ctx) }.getOrNull() ?: return
        if (nfc.isEnabled) out += Check(Level.INFO, ctx.getString(R.string.harden_nfc), ctx.getString(R.string.harden_nfc_detail),
            Settings.ACTION_NFC_SETTINGS)
    }

    /** Open (passwordless) Wi-Fi lets anyone nearby watch unencrypted traffic and spoof the network. */
    private fun wifi(ctx: Context, out: MutableList<Check>) {
        if (Build.VERSION.SDK_INT < 31) return
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        // Ask the underlying network, not a VPN on top of it.
        val wifi = cm.allNetworks.mapNotNull { cm.getNetworkCapabilities(it) }
            .firstOrNull { it.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) } ?: return
        val info = wifi.transportInfo as? WifiInfo ?: return
        if (info.currentSecurityType == WifiInfo.SECURITY_TYPE_OPEN) out += Check(Level.WARN,
            ctx.getString(R.string.harden_wifi_open), ctx.getString(R.string.harden_wifi_open_detail), Settings.ACTION_WIFI_SETTINGS)
    }

    /** Wi-Fi/Bluetooth scanning while "off" keeps radios listening and helps location tracking. */
    private fun scanning(ctx: Context, out: MutableList<Check>) {
        val cr = ctx.contentResolver
        val wifi = runCatching { Settings.Global.getInt(cr, "wifi_scan_always_enabled") }.getOrNull()
        val ble = runCatching { Settings.Global.getInt(cr, "ble_scan_always_enabled") }.getOrNull()
        if (wifi == 1 || ble == 1) out += Check(Level.INFO, ctx.getString(R.string.harden_scanning),
            ctx.getString(R.string.harden_scanning_detail), Settings.ACTION_LOCATION_SOURCE_SETTINGS)
    }

    private fun screenTimeout(ctx: Context, out: MutableList<Check>) {
        val ms = runCatching { Settings.System.getInt(ctx.contentResolver, Settings.System.SCREEN_OFF_TIMEOUT) }.getOrNull() ?: return
        if (ms > 5 * 60_000) out += Check(Level.INFO, ctx.getString(R.string.harden_timeout, Fmt.duration(ms.toLong())),
            ctx.getString(R.string.harden_timeout_detail), Settings.ACTION_DISPLAY_SETTINGS)
    }
}
