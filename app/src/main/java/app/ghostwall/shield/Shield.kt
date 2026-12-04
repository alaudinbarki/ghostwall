package app.ghostwall.shield

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import androidx.core.content.ContextCompat
import app.ghostwall.Bg
import app.ghostwall.Notifier
import app.ghostwall.Prefs
import app.ghostwall.R
import app.ghostwall.core.AppActivity
import app.ghostwall.core.Dns
import app.ghostwall.core.DnsQuery
import app.ghostwall.core.DomainMatcher
import app.ghostwall.core.HashIndex
import app.ghostwall.core.HostsParser
import app.ghostwall.core.Ipv4Udp
import app.ghostwall.core.UdpPacket
import app.ghostwall.core.Verdict
import app.ghostwall.scan.AppScanner
import java.io.BufferedReader
import java.io.File
import java.io.FileDescriptor
import java.io.InputStream
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.net.URL
import java.util.ArrayDeque
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.HttpsURLConnection

/** Live counters. Memory only: Ghostwall keeps no history of the sites you visit. */
object ShieldStats {
    @Volatile var running = false
    @Volatile var startedAt = 0L
    val queries = AtomicLong()
    val blocked = AtomicLong()
    /** Lookups the upstream (encrypted or plain) server failed to answer. */
    val upstreamErrors = AtomicLong()
    @Volatile var lastUpstreamOk = 0L
    /** True while lookups go to the other resolver because the chosen one is blocked. */
    @Volatile var usingFallback = false
    @Volatile var lastUpstreamError = 0L

    /** True when lookups are currently failing upstream (last result was a failure). */
    val upstreamFailing get() = lastUpstreamError > lastUpstreamOk
    /** Per-app lookups, bounded (see AppActivity). */
    val apps = AppActivity()
    private val recent = ArrayDeque<String>(RECENT)
    private const val RECENT = 40

    fun recordBlocked(name: String) {
        blocked.incrementAndGet()
        synchronized(recent) {
            recent.remove(name)
            if (recent.size == RECENT) recent.removeLast()
            recent.addFirst(name)
        }
    }

    fun recentBlocked(): List<String> = synchronized(recent) { recent.toList() }
    fun forget(name: String) = synchronized(recent) { recent.remove(name) }

    fun reset() {
        queries.set(0); blocked.set(0); upstreamErrors.set(0); lastUpstreamOk = 0; lastUpstreamError = 0
        apps.clear()
        synchronized(recent) { recent.clear() }
    }
}

/** The lists Ghostwall can use. Hosts-file lists match exact names; wildcard lists cover subdomains too. */
enum class ListSource(val key: String, val url: String?, val wildcard: Boolean, val title: Int, val detail: Int) {
    // Order = order on the Shield screen. Each list is also used by the link checker.
    ADS("stevenblack", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", false,
        R.string.list_ads, R.string.list_ads_detail),
    THREATS("threats", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt", true,
        R.string.list_threats, R.string.list_threats_detail),
    PHISHING("phishing", "https://phishing.army/download/phishing_army_blocklist.txt", false,
        R.string.list_phishing, R.string.list_phishing_detail),
    SCAM("scam", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/fake-onlydomains.txt", true,
        R.string.list_scam, R.string.list_scam_detail),
    BYPASS("bypass", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-vpn-proxy-bypass-onlydomains.txt", true,
        R.string.list_bypass, R.string.list_bypass_detail),
    CUSTOM("custom", null, false, R.string.list_custom, R.string.list_custom_detail),
}

object Blocklist {
    private const val MAX_BYTES = 40L * 1024 * 1024
    const val STALE_MS = 7L * 24 * 3_600_000

    fun file(ctx: Context, src: ListSource) = File(ctx.filesDir, "list-${src.key}.bin")

    @Volatile private var builtin: HashIndex? = null

    fun builtin(ctx: Context): HashIndex = builtin ?: synchronized(this) {
        builtin ?: ctx.assets.open("builtin_blocklist.txt").bufferedReader().use(HostsParser::parse).also { builtin = it }
    }

    @Volatile private var stalkerHosts: HashIndex? = null

    /** Command-and-control servers of known stalkerware (Echap, CC BY 4.0): always blocked, exact names. */
    fun stalkerwareHosts(ctx: Context): HashIndex = stalkerHosts ?: synchronized(this) {
        stalkerHosts ?: runCatching { ctx.assets.open("stalkerware_hosts.txt").bufferedReader().use(HostsParser::parse) }
            .getOrDefault(HashIndex.EMPTY).also { stalkerHosts = it }
    }

    /** Domain count from the 12-byte header only, without loading the list. */
    fun count(ctx: Context, src: ListSource): Int = runCatching {
        java.io.RandomAccessFile(file(ctx, src), "r").use { f -> f.seek(8); f.readInt() }
    }.getOrDefault(0)

    fun updatedAt(ctx: Context, src: ListSource) = file(ctx, src).lastModified()

    fun read(ctx: Context, src: ListSource) = HashIndex.readFrom(file(ctx, src)) ?: HashIndex.EMPTY

    fun load(ctx: Context): DomainMatcher {
        // v0.1 kept a single downloaded list in hosts.bin; it was StevenBlack.
        File(ctx.filesDir, "hosts.bin").takeIf { it.isFile }?.renameTo(file(ctx, ListSource.ADS))
        val exact = HashIndex.merge(listOf(stalkerwareHosts(ctx)) + ListSource.entries.filter { !it.wildcard }.map { read(ctx, it) })
        val wild = HashIndex.merge(listOf(builtin(ctx)) + ListSource.entries.filter { it.wildcard }.map { read(ctx, it) })
        return DomainMatcher(exact, wild, Prefs(ctx).allowlist)
    }

    /** Downloads a list over HTTPS. Returns the number of domains. */
    fun download(ctx: Context, src: ListSource): Int {
        val conn = URL(src.url ?: error("no URL")).openConnection() as HttpsURLConnection
        conn.connectTimeout = 15_000
        conn.readTimeout = 30_000
        conn.setRequestProperty("User-Agent", "Ghostwall")
        try {
            if (conn.responseCode != 200) error(ctx.getString(R.string.list_http_error, conn.responseCode))
            return importStream(ctx, conn.inputStream, src)
        } finally {
            conn.disconnect()
        }
    }

    /** Imports any hosts or domain list (from a download or a file you picked). */
    fun importStream(ctx: Context, input: InputStream, src: ListSource = ListSource.CUSTOM): Int {
        val tooBig = ctx.getString(R.string.list_too_big)
        val capped = object : InputStream() {
            var count = 0L
            override fun read(): Int = input.read().also { if (it >= 0 && ++count > MAX_BYTES) error(tooBig) }
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                val n = input.read(b, off, len)
                if (n > 0) { count += n; if (count > MAX_BYTES) error(tooBig) }
                return n
            }
        }
        val idx = BufferedReader(InputStreamReader(capped, Charsets.UTF_8), 64 * 1024).use(HostsParser::parse)
        if (idx.size == 0) error(ctx.getString(R.string.list_empty))
        idx.writeTo(file(ctx, src))
        return idx.size
    }

    fun remove(ctx: Context, src: ListSource) { file(ctx, src).delete() }

    /**
     * Re-downloads lists the user turned on that are older than a week, only on an unmetered
     * network. Called from the background watch job. Returns how many were updated.
     */
    fun refreshStale(ctx: Context): Int {
        val cm = ctx.getSystemService(android.net.ConnectivityManager::class.java)
        if (cm.isActiveNetworkMetered) return 0
        var n = 0
        for (src in ListSource.entries) {
            if (src.url == null || !file(ctx, src).isFile) continue
            if (System.currentTimeMillis() - updatedAt(ctx, src) < STALE_MS) continue
            if (runCatching { download(ctx, src) }.isSuccess) n++
        }
        return n
    }
}

/**
 * Local DNS filter. The VPN routes only one fake DNS address into Ghostwall; all other
 * traffic goes straight to the network untouched, so speed and battery stay the same.
 * Each DNS question is answered with 0.0.0.0 when blocked, or forwarded to Quad9/Cloudflare.
 */
class ShieldVpnService : VpnService(), Runnable {
    @Volatile private var tun: ParcelFileDescriptor? = null
    @Volatile private var stopping = false
    @Volatile private var matcher = DomainMatcher.EMPTY
    @Volatile private var blockedUids = IntArray(0)
    @Volatile private var upstream: List<InetAddress> = emptyList()
    @Volatile private var encrypted: EncryptedDns? = null
    /** The other trusted resolver, used only when the chosen one is unreachable (still encrypted). */
    @Volatile private var encryptedAlt: EncryptedDns? = null
    @Volatile private var thread: Thread? = null
    private var pool: ThreadPoolExecutor? = null
    private val writeLock = Any()
    private val cm by lazy { getSystemService(ConnectivityManager::class.java) }

    private var live: app.ghostwall.watch.LiveWatch? = null

    private val packageWatcher = object : BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) {
            if (i.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return
            val pkg = i.data?.schemeSpecificPart ?: return
            Bg.fire {
                val a = AppScanner(c).scanOne(pkg, AppScanner.loadHashes(c)) ?: return@fire
                if (a.verdict >= Verdict.REVIEW) Notifier.appAlert(c, pkg,
                    c.getString(R.string.shield_new_app_title, a.facts.label),
                    c.getString(R.string.shield_new_app_detail, a.reasons.take(2).joinToString(". ") { it.title }))
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        ContextCompat.registerReceiver(this, packageWatcher,
            IntentFilter(Intent.ACTION_PACKAGE_ADDED).apply { addDataScheme("package") },
            ContextCompat.RECEIVER_NOT_EXPORTED)
        live = app.ghostwall.watch.LiveWatch(this).also { it.start() }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                Prefs(this).shieldWanted = false
                shutdown(); stopSelf()
                return START_NOT_STICKY
            }
            ACTION_RESTART -> {
                // A fresh tunnel is a fresh network to Android, with an empty DNS cache.
                shutdown()
                goForeground()
                stopping = false
                thread = Thread(this, "gw-shield").also { it.start() }
                return START_STICKY
            }
            ACTION_RELOAD -> {
                Bg.fire { loadConfig() }
                live?.stop(); live = app.ghostwall.watch.LiveWatch(this).also { it.start() }
                return START_STICKY
            }
        }
        if (thread == null) {
            goForeground()
            stopping = false
            thread = Thread(this, "gw-shield").also { it.start() }
        }
        return START_STICKY
    }

    private fun goForeground() {
        val stop = PendingIntent.getService(this, 0, Intent(this, ShieldVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE)
        runCatching {
            val n = Notifier.shield(this, stop)
            if (Build.VERSION.SDK_INT >= 34) startForeground(Notifier.ID_SHIELD, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
            else startForeground(Notifier.ID_SHIELD, n)
        }
    }

    override fun run() {
        try {
            loadConfig()
            val b = Builder()
                .setSession("Ghostwall Shield")
                .addAddress(TUN_ADDR, 24)
                .addDnsServer(DNS_ADDR)
                .addRoute(DNS_ADDR, 32)
                .allowFamily(OsConstants.AF_INET6)
            if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)
            // Ghostwall's own traffic (encrypted DNS, list downloads) must not loop into the tunnel.
            runCatching { b.addDisallowedApplication(packageName) }
            val pfd = b.establish() ?: return // not prepared: the user has to allow it in the app first
            tun = pfd
            pool = ThreadPoolExecutor(2, 6, 30, TimeUnit.SECONDS, ArrayBlockingQueue(256),
                { r -> Thread(r, "gw-dns").apply { isDaemon = true } }, ThreadPoolExecutor.DiscardOldestPolicy())
            ShieldStats.reset()
            ShieldStats.startedAt = System.currentTimeMillis()
            ShieldStats.running = true
            loop(pfd.fileDescriptor)
        } catch (_: Exception) {
        } finally {
            // After a restart a newer thread owns the tunnel; only the current one may say "off".
            val current = thread
            if (current == null || current === Thread.currentThread()) ShieldStats.running = false
        }
    }

    private fun loadConfig() {
        matcher = Blocklist.load(this)
        val prefs = Prefs(this)
        val cloudflare = prefs.upstream == "cloudflare"
        // Literal IPs: InetAddress.getByName does no DNS lookup for them.
        upstream = (if (cloudflare) CLOUDFLARE else QUAD9).map(InetAddress::getByName)
        val old = listOf(encrypted, encryptedAlt)
        val cf = { EncryptedDns(this, CLOUDFLARE.map(InetAddress::getByName), "cloudflare-dns.com", URL(DOH_CLOUDFLARE)) }
        val q9 = { EncryptedDns(this, QUAD9.map(InetAddress::getByName), "dns.quad9.net", null) } // Quad9 DoH needs HTTP/2
        encrypted = if (!prefs.encryptedDns) null else if (cloudflare) cf() else q9()
        encryptedAlt = if (!prefs.encryptedDns) null else if (cloudflare) q9() else cf()
        ShieldStats.usingFallback = false
        old.forEach { it?.close() }
        blockedUids = prefs.blockedApps.mapNotNull { pkg -> runCatching { packageManager.getPackageUid(pkg, 0) }.getOrNull() }
            .toIntArray().apply { sort() }
    }

    /** The packet thread only parses and hands off; it never blocks on the network or a binder call. */
    private fun loop(fd: FileDescriptor) {
        val poll = arrayOf(StructPollfd().apply { this.fd = fd; events = OsConstants.POLLIN.toShort() })
        val buf = ByteArray(32 * 1024)
        while (!stopping) {
            poll[0].revents = 0
            val ready = try { Os.poll(poll, 1000) } catch (e: ErrnoException) {
                if (e.errno == OsConstants.EINTR) continue else return
            }
            if (ready == 0) continue
            if (poll[0].revents.toInt() and (OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL) != 0) return
            val len = try { Os.read(fd, buf, 0, buf.size) } catch (e: ErrnoException) {
                if (e.errno == OsConstants.EAGAIN || e.errno == OsConstants.EINTR) continue else return
            }
            if (len > 0) handle(buf, len, fd)
        }
    }

    private fun handle(buf: ByteArray, len: Int, fd: FileDescriptor) {
        val pkt = Ipv4Udp.parse(buf, len) ?: return
        if (pkt.dstPort != 53) return
        val q = Dns.parseQuery(buf, pkt.payloadOffset, pkt.payloadLength) ?: return
        val payload = pkt.payload()
        val copy = UdpPacket(pkt.srcAddr, pkt.dstAddr, pkt.srcPort, pkt.dstPort, payload, 0, payload.size)
        pool?.execute { resolve(copy, q, fd) }
    }

    /** Which app sent this lookup (Android 10+, VPN apps only). -1 when unknown. */
    private fun ownerUid(p: UdpPacket): Int {
        if (Build.VERSION.SDK_INT < 29) return -1
        return runCatching {
            cm.getConnectionOwnerUid(OsConstants.IPPROTO_UDP,
                InetSocketAddress(InetAddress.getByAddress(p.srcAddr), p.srcPort),
                InetSocketAddress(InetAddress.getByAddress(p.dstAddr), p.dstPort))
        }.getOrDefault(-1)
    }

    private fun resolve(p: UdpPacket, q: DnsQuery, fd: FileDescriptor) {
        val uid = ownerUid(p)
        val appBlocked = uid >= 0 && blockedUids.binarySearch(uid) >= 0
        val blocked = appBlocked || matcher.isBlocked(q.name)
        ShieldStats.queries.incrementAndGet()
        if (uid >= 0) ShieldStats.apps.record(uid, q.name, blocked, System.currentTimeMillis())
        if (blocked) {
            if (!appBlocked) ShieldStats.recordBlocked(q.name) else ShieldStats.blocked.incrementAndGet()
            // An app-specific "no" must not be cached for other apps (TTL 0).
            write(fd, Ipv4Udp.reply(p, Dns.blockedResponse(p.buffer, 0, q, ttl = if (appBlocked) 0 else 60)))
            return
        }
        val enc = encrypted
        val answer = if (enc == null) udp(p) else runCatching { enc.resolve(p.buffer) }.recoverCatching { first ->
            // The chosen resolver is unreachable (some networks block it): use the other trusted
            // resolver, still encrypted. Plain text is never used.
            val alt = encryptedAlt ?: throw first
            alt.resolve(p.buffer).also { ShieldStats.usingFallback = true }
        }.onSuccess { if (ShieldStats.usingFallback && runCatching { enc.isHealthy() }.getOrDefault(false)) ShieldStats.usingFallback = false }
        .onFailure { e ->
            // Error type only, never the domain: nothing about your browsing goes into the log.
            android.util.Log.w("Ghostwall", "encrypted DNS failed: ${e.javaClass.simpleName}: ${e.message}")
        }.getOrNull()
        // While any app is cut off, stop Android's shared DNS cache from handing it answers
        // that other apps fetched: TTL 0 means "don't cache".
        if (answer != null && blockedUids.isNotEmpty()) Dns.capTtl(answer, answer.size, 0)
        if (answer == null) { ShieldStats.upstreamErrors.incrementAndGet(); ShieldStats.lastUpstreamError = System.currentTimeMillis() }
        else ShieldStats.lastUpstreamOk = System.currentTimeMillis()
        write(fd, Ipv4Udp.reply(p, answer ?: Dns.servfail(p.buffer, 0, q)))
    }

    private fun udp(p: UdpPacket): ByteArray? {
        val resp = ByteArray(4096)
        for (server in upstream) {
            try {
                DatagramSocket().use { s ->
                    protect(s)
                    s.soTimeout = 2500
                    s.send(DatagramPacket(p.buffer, p.payloadLength, server, 53))
                    val dp = DatagramPacket(resp, resp.size)
                    s.receive(dp)
                    return resp.copyOf(dp.length)
                }
            } catch (_: SocketTimeoutException) {
            } catch (_: Exception) {
                return null
            }
        }
        return null
    }

    private fun write(fd: FileDescriptor, bytes: ByteArray) {
        if (stopping) return
        synchronized(writeLock) { runCatching { Os.write(fd, bytes, 0, bytes.size) } }
    }

    private fun shutdown() {
        stopping = true
        pool?.shutdownNow(); pool = null
        encrypted?.close()
        runCatching { tun?.close() }; tun = null
        thread?.interrupt(); thread = null
        ShieldStats.running = false
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
    }

    override fun onRevoke() {
        // Another VPN took over, or the user turned it off in system settings.
        Prefs(this).shieldWanted = false
        shutdown(); stopSelf()
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(packageWatcher) }
        live?.stop(); live = null
        shutdown()
        super.onDestroy()
    }

    companion object {
        const val ACTION_STOP = "app.ghostwall.shield.STOP"
        const val ACTION_RELOAD = "app.ghostwall.shield.RELOAD"
        const val ACTION_RESTART = "app.ghostwall.shield.RESTART"
        // RFC 5737 TEST-NET-1: never used on real networks, so it cannot collide with yours.
        private const val TUN_ADDR = "192.0.2.1"
        private const val DNS_ADDR = "192.0.2.2"
        // Quad9 also refuses to resolve known malware and phishing domains.
        private val QUAD9 = listOf("9.9.9.9", "149.112.112.112")
        private val CLOUDFLARE = listOf("1.1.1.1", "1.0.0.1")
        private const val DOH_CLOUDFLARE = "https://cloudflare-dns.com/dns-query"

        fun start(ctx: Context) = ContextCompat.startForegroundService(ctx, Intent(ctx, ShieldVpnService::class.java))
        fun stop(ctx: Context) = ctx.startService(Intent(ctx, ShieldVpnService::class.java).setAction(ACTION_STOP))
        fun restart(ctx: Context) { if (ShieldStats.running) ctx.startService(Intent(ctx, ShieldVpnService::class.java).setAction(ACTION_RESTART)) }
        fun reload(ctx: Context) { if (ShieldStats.running) ctx.startService(Intent(ctx, ShieldVpnService::class.java).setAction(ACTION_RELOAD)) }
    }
}
