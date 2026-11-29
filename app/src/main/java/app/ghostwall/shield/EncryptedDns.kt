package app.ghostwall.shield

import android.net.VpnService
import app.ghostwall.core.Dns
import app.ghostwall.core.DnsFraming
import java.io.DataInputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.util.concurrent.ArrayBlockingQueue
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Encrypted DNS with no plain-text fallback.
 *
 * 1. DNS-over-TLS (RFC 7858, port 853): connects straight to the resolver's IP (no lookup
 *    needed to find it), checks its certificate against the resolver's name, and keeps up to
 *    four connections open for reuse, so most lookups cost one round trip, no TLS handshake.
 * 2. DNS-over-HTTPS over HTTP/1.1 (port 443), for networks that block port 853. Cloudflare
 *    accepts HTTP/1.1; Quad9 requires HTTP/2, which Android's built-in client lacks (measured
 *    2026-11-28: Quad9 answers HTTP 505).
 *
 * A route that fails is skipped for five minutes so lookups don't keep waiting on it.
 */
class EncryptedDns(
    private val vpn: VpnService,
    private val ips: List<InetAddress>,
    private val hostname: String,
    private val dohUrl: URL?,
) {
    private val idle = ArrayBlockingQueue<SSLSocket>(4)
    private val tls = SSLSocketFactory.getDefault() as SSLSocketFactory
    @Volatile private var dotBrokenUntil = 0L
    @Volatile private var dohBrokenUntil = 0L

    /** Returns the answer, or throws when every encrypted route failed. */
    fun resolve(query: ByteArray): ByteArray {
        val now = System.currentTimeMillis()
        var last: Exception? = null
        if (now >= dotBrokenUntil) {
            try { return dot(query) } catch (e: Exception) { last = e; dotBrokenUntil = now + BACKOFF_MS }
        }
        if (dohUrl != null && now >= dohBrokenUntil) {
            try { return doh(dohUrl, query) } catch (e: Exception) { last = e; dohBrokenUntil = now + BACKOFF_MS }
        }
        throw last ?: IOException("all encrypted routes are paused after recent failures")
    }

    private fun dot(query: ByteArray): ByteArray {
        var last: IOException? = null
        // Two tries: a pooled connection may have been closed by the server while idle.
        repeat(2) {
            val s = idle.poll() ?: open()
            try {
                DnsFraming.write(s.outputStream, query)
                val answer = DnsFraming.read(DataInputStream(s.inputStream))
                if (!idle.offer(s)) s.close()
                return answer
            } catch (e: IOException) {
                runCatching { s.close() }
                last = e
            }
        }
        throw last!!
    }

    private fun open(): SSLSocket {
        var last: IOException? = null
        for (ip in ips) {
            try {
                val plain = Socket()
                vpn.protect(plain)
                plain.connect(InetSocketAddress(ip, 853), CONNECT_MS)
                val s = tls.createSocket(plain, hostname, 853, true) as SSLSocket
                s.soTimeout = READ_MS
                s.startHandshake()
                if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(hostname, s.session)) {
                    s.close(); throw IOException("certificate does not match $hostname")
                }
                return s
            } catch (e: IOException) { last = e }
        }
        throw last ?: IOException("no resolver address")
    }

    private fun doh(url: URL, query: ByteArray): ByteArray {
        val id = Dns.idOf(query)
        val conn = url.openConnection() as HttpsURLConnection
        conn.requestMethod = "POST"
        conn.doOutput = true
        conn.connectTimeout = CONNECT_MS
        conn.readTimeout = READ_MS
        conn.setRequestProperty("Content-Type", "application/dns-message")
        conn.setRequestProperty("Accept", "application/dns-message")
        val body = Dns.withId(query, query.size, 0) // ID 0 lets the server cache answers
        conn.setFixedLengthStreamingMode(body.size)
        conn.outputStream.use { it.write(body) }
        val code = conn.responseCode
        if (code != 200) { conn.errorStream?.close(); throw IOException("HTTP $code") }
        val resp = conn.inputStream.use { it.readBytes() } // read to the end: keeps the connection alive
        if (resp.size < 12) throw IOException("short answer")
        return Dns.withId(resp, resp.size, id)
    }

    fun close() {
        while (true) { val s = idle.poll() ?: break; runCatching { s.close() } }
    }

    companion object {
        private const val CONNECT_MS = 3000
        private const val READ_MS = 4000
        private const val BACKOFF_MS = 5 * 60_000L
    }
}
