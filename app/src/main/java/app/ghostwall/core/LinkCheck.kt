package app.ghostwall.core

import java.net.IDN

/**
 * The link and message checker: "is this link / SMS / WhatsApp message safe?"
 *
 * Everything is decided on the phone from bundled and downloaded data; nothing you check is sent
 * anywhere. A verdict is only as good as its reasons, so every report lists them, the good ones
 * (official site, HTTPS) as well as the bad ones.
 */
enum class LinkVerdict { NO_SIGNS, OFFICIAL, SUSPICIOUS, DANGEROUS }

/** One reason. Negative [weight] = a good sign. */
data class Finding(val weight: Int, val title: String, val detail: String = "")

data class LinkReport(
    val input: String,
    val host: String,
    /** The part of the address that someone actually owns, e.g. `evil.xyz` in `paypal.com.evil.xyz`. */
    val site: String?,
    val verdict: LinkVerdict,
    val score: Int,
    val findings: List<Finding>,
)

data class MessageReport(val verdict: LinkVerdict, val score: Int, val text: List<Finding>, val links: List<LinkReport>)

/** Which blocklist (if any) names a host. */
data class ListHit(val name: String, val dangerous: Boolean)

fun interface ListLookup { fun find(host: String): ListHit? }

/** One downloaded or bundled list for [ListLookup]. */
class NamedList(val name: String, val dangerous: Boolean, index: HashIndex, wildcard: Boolean) {
    val matcher = if (wildcard) DomainMatcher(HashIndex.EMPTY, index) else DomainMatcher(index, HashIndex.EMPTY)
}

class Lists(private val lists: List<NamedList>) : ListLookup {
    /** Dangerous lists win over ad lists when a host is on both. */
    override fun find(host: String): ListHit? {
        var ads: ListHit? = null
        for (l in lists) if (l.matcher.isBlocked(host)) {
            if (l.dangerous) return ListHit(l.name, true)
            if (ads == null) ads = ListHit(l.name, false)
        }
        return ads
    }
}

/** The Public Suffix List: knows that `com.pk` and `co.uk` are suffixes, so `x.com.pk` is the owned name. */
class PublicSuffixes(rules: Sequence<String>) {
    private val exact = HashSet<String>()
    private val wild = HashSet<String>()
    private val except = HashSet<String>()

    init {
        for (raw in rules) {
            val r = raw.trim()
            if (r.isEmpty() || r.startsWith("//")) continue
            when {
                r.startsWith("!") -> except += ascii(r.substring(1))
                r.startsWith("*.") -> wild += ascii(r.substring(2))
                else -> exact += ascii(r)
            }
        }
    }

    private fun ascii(s: String) = if (s.all { it.code < 128 }) s.lowercase()
        else runCatching { IDN.toASCII(s, IDN.ALLOW_UNASSIGNED).lowercase() }.getOrDefault(s.lowercase())

    /** Longest matching public suffix, or null when the last label isn't a known top-level domain. */
    fun suffixOf(host: String): String? {
        val labels = host.split('.')
        for (i in labels.indices) {
            val cand = labels.subList(i, labels.size).joinToString(".")
            if (cand in except) return labels.subList(i + 1, labels.size).joinToString(".")
            if (cand in exact) return cand
            if (i + 1 < labels.size && labels.subList(i + 1, labels.size).joinToString(".") in wild) return cand
        }
        return null
    }

    /** `login.paypal.com` -> `paypal.com`; null for bare suffixes and unknown TLDs. */
    fun registrable(host: String): String? {
        val suffix = suffixOf(host) ?: return null
        if (host == suffix || !host.endsWith(".$suffix")) return null
        val rest = host.substring(0, host.length - suffix.length - 1)
        return rest.substringAfterLast('.') + "." + suffix
    }

    companion object {
        val EMPTY = PublicSuffixes(emptySequence())
    }
}

/** Brands people impersonate, with the domains they really own. Line format: `keyword domain domain...`. */
class Brands(lines: Sequence<String>) {
    class Brand(val keyword: String, val name: String, val domains: Set<String>)

    val all: List<Brand> = lines.mapNotNull { raw ->
        val l = raw.trim()
        if (l.isEmpty() || l.startsWith('#')) return@mapNotNull null
        val parts = l.split(Regex("\\s+"))
        if (parts.size < 2) return@mapNotNull null
        val (kw, name) = parts[0].split('|').let { it[0].lowercase() to (it.getOrNull(1) ?: it[0].replaceFirstChar(Char::uppercase)) }
        Brand(kw, name, parts.drop(1).map { it.lowercase() }.toSet())
    }.toList()

    private val bySite = HashMap<String, Brand>().apply { all.forEach { b -> b.domains.forEach { putIfAbsent(it, b) } } }

    fun ownerOf(site: String): Brand? = bySite[site]

    companion object {
        val EMPTY = Brands(emptySequence())
    }
}

class LinkChecker(
    private val psl: PublicSuffixes,
    private val brands: Brands,
    private val lists: ListLookup,
) {
    fun checkLink(raw: String): LinkReport? {
        val u = Url.parse(raw) ?: return null
        val f = ArrayList<Finding>()
        val host = u.host
        val isIp = isIpLiteral(host)
        val site = if (isIp) null else psl.registrable(host)
        if (!isIp && site == null) return null // not a real internet address ("readme.txt", "e.g.")

        val hit = lists.find(host)
        if (hit != null) f += if (hit.dangerous) Finding(100, "On the ${hit.name} list",
            "Security researchers have reported this address as harmful. Don't open it, and don't enter anything on it.")
        else Finding(10, "On the ${hit.name} list", "The Shield blocks it. Not a scam site by itself.")

        val official = site?.let(brands::ownerOf)
        if (official != null && hit?.dangerous != true) f += Finding(-60, "Official ${official.name} address",
            "$site belongs to ${official.name}.")

        if (isIp) f += Finding(35, "Uses a bare number instead of a name",
            "Real companies use names. Numeric addresses are typical for short-lived scam and malware servers.")
        if (u.userInfo != null) f += Finding(50, "Hides the real address after '@'",
            "Everything before '@' is ignored by the browser. The page really opens on $host.")
        if (u.port != null && u.port != 443 && u.port != 80) f += Finding(15, "Uses an unusual port (${u.port})")

        if (site != null && official == null) {
            brandTricks(host, site, f)
            spelling(host, site, f)
            if (site.substringAfterLast('.') in RISKY_TLDS) f += Finding(15, "Cheap domain ending (.${site.substringAfterLast('.')})",
                "This ending is popular with scam sites because it costs almost nothing.")
            if (host.removeSuffix(site).count { it == '.' } >= 4) f += Finding(15, "Very long address", "Long chains of names are used to push the real site out of view.")
            if (site in SHORTENERS) f += Finding(20, "Short link: the real destination is hidden",
                "Open it only if you trust the sender. Scammers use short links to hide where they go.")
            val lures = LURES.filter { w -> host.contains(w) || u.path.contains(w) }
            if (lures.isNotEmpty()) f += Finding(minOf(20, 10 * lures.size), "Bait words: ${lures.take(3).joinToString(", ")}",
                "Words like these are common on fake login and prize pages.")
        }
        if (u.path.substringBefore('?').endsWith(".apk")) f += Finding(40, "Downloads an Android app file",
            "Apps from links skip Play Store checks. This is the most common way phone malware arrives.")
        if (u.scheme == "http") f += Finding(10, "Not encrypted (http)", "Anyone on the network can read or change this page.")
        else if (u.scheme == "https" && hit?.dangerous != true) f += Finding(0, "Encrypted (https)", "Good, but scam sites have this too; it doesn't prove a site is honest.")

        f.sortWith(BAD_FIRST)
        val score = f.sumOf { it.weight }.coerceIn(0, 100)
        val verdict = when {
            hit?.dangerous == true || score >= DANGER_AT -> LinkVerdict.DANGEROUS
            score >= SUSPICIOUS_AT -> LinkVerdict.SUSPICIOUS
            official != null -> LinkVerdict.OFFICIAL
            else -> LinkVerdict.NO_SIGNS
        }
        return LinkReport(raw, u.display, site, verdict, score, f)
    }

    /** Brand names in someone else's address: paypal.com.evil.xyz, paypal-secure.net, login.paypal.evil.com. */
    private fun brandTricks(host: String, site: String, f: MutableList<Finding>) {
        val sub = host.removeSuffix(site).trimEnd('.')
        for (b in brands.all) {
            val inSub = b.domains.firstOrNull { d -> sub == d || sub.endsWith(".$d") || sub.contains("$d.") }
            if (inSub != null) {
                f += Finding(70, "Pretends to be ${b.name}", "It starts with \"$inSub\", but the site is really $site, which ${b.name} doesn't own.")
                return
            }
            val tokens = host.removeSuffix(site.substringAfter('.')).split('.', '-', '_')
            if (b.keyword in tokens && (b.keyword.length > 3 || LURES.any { host.contains(it) })) {
                f += Finding(45, "Uses the name ${b.name}, but isn't ${b.name}", "${b.name}'s real addresses: ${b.domains.take(3).joinToString(", ")}.")
                return
            }
        }
    }

    /** Look-alike spelling: paypa1.com, rnicrosoft.com, аpple.com (Cyrillic а), amazom.com. */
    private fun spelling(host: String, site: String, f: MutableList<Finding>) {
        val decoded = runCatching { IDN.toUnicode(site, IDN.ALLOW_UNASSIGNED) }.getOrDefault(site)
        val label = decoded.substringBefore('.')
        val nonAscii = decoded.any { it.code > 127 }
        if (nonAscii) {
            if (mixedScript(label)) f += Finding(60, "Mixes letters from different alphabets",
                "\"$decoded\" mixes alphabets so a fake letter looks like a real one.")
            else f += Finding(25, "Uses non-English letters ($decoded)", "Some letters look identical to English ones and are used to fake well-known names.")
        }
        val skeleton = skeleton(label)
        for (b in brands.all) {
            if (b.keyword.length < 4) continue
            val k = b.keyword
            val lookalike = (skeleton == k && label != k) || (k.length >= 6 && label.length >= 5 && label[0] == k[0] && label != k && distance(label, k) == 1)
            val tokenLookalike = label.split('-').any { t -> t != k && t.length >= 4 && (skeleton(t) == k || (k.length >= 6 && t[0] == k[0] && distance(t, k) == 1)) }
            if (lookalike || tokenLookalike) {
                f += Finding(70, "Look-alike of ${b.name}", "\"$decoded\" is spelled to look like ${b.name} (${b.domains.first()}). Classic phishing trick.")
                return
            }
        }
    }

    fun checkMessage(text: String): MessageReport {
        val links = extractLinks(text).mapNotNull(::checkLink).distinctBy { it.host + it.input }
        val lower = text.lowercase()
        val t = ArrayList<Finding>()
        val warnsNotToShare = SAFE_OTP.containsMatchIn(lower)
        for (rule in TEXT_RULES) {
            if (rule.otp && warnsNotToShare) continue
            if (rule.re.containsMatchIn(lower)) t += Finding(rule.weight, rule.title, rule.detail)
        }
        if (warnsNotToShare && links.isEmpty()) t += Finding(-10, "Warns you not to share codes", "Real banks and apps say this. Still check the sender.")
        t.sortWith(BAD_FIRST)
        val textScore = t.sumOf { it.weight }.coerceIn(0, 100)
        val worstLink = links.maxByOrNull { it.verdict.ordinal }
        // Scam wording plus any link is a stronger signal than either alone.
        val score = (textScore + (if (links.isNotEmpty() && textScore >= SUSPICIOUS_AT) 15 else 0)).coerceAtMost(100)
        val textVerdict = when {
            score >= DANGER_AT -> LinkVerdict.DANGEROUS
            score >= SUSPICIOUS_AT -> LinkVerdict.SUSPICIOUS
            else -> LinkVerdict.NO_SIGNS
        }
        val verdict = listOfNotNull(textVerdict, worstLink?.verdict).maxBy { it.ordinal }
        return MessageReport(verdict, maxOf(score, worstLink?.score ?: 0), t, links)
    }

    fun extractLinks(text: String): List<String> =
        LINK_RE.findAll(text).map { it.value.trimEnd('.', ',', ';', ':', '!', '?', ')', ']', '\'', '"', '>') }
            .filter { it.length >= 4 }.distinct().toList()

    private class Rule(val weight: Int, val title: String, val detail: String, val re: Regex, val otp: Boolean = false)

    companion object {
        const val SUSPICIOUS_AT = 25
        const val DANGER_AT = 60

        /** Warnings first (strongest first), then good signs (strongest first). */
        val BAD_FIRST: Comparator<Finding> = compareByDescending<Finding> { it.weight > 0 }.thenByDescending { kotlin.math.abs(it.weight) }

        fun isIpLiteral(h: String) = h.startsWith('[') || (h.isNotEmpty() && h.all { it.isDigit() || it == '.' } && h.count { it == '.' } == 3)

        /** Maps look-alike characters to the letter they imitate: paypa1 -> paypal, rnicrosoft -> microsoft. */
        fun skeleton(s: String): String {
            val b = StringBuilder(s.length)
            for (c in s.lowercase()) b.append(CONFUSABLE[c] ?: c)
            return b.toString().replace("rn", "m").replace("vv", "w")
        }

        private val CONFUSABLE = mapOf(
            '0' to 'o', '1' to 'l', '3' to 'e', '4' to 'a', '5' to 's', '7' to 't', '$' to 's', '|' to 'l', '!' to 'i',
            'а' to 'a', 'е' to 'e', 'о' to 'o', 'р' to 'p', 'с' to 'c', 'у' to 'y', 'х' to 'x', 'і' to 'i', 'ј' to 'j',
            'ѕ' to 's', 'ԁ' to 'd', 'ӏ' to 'l', 'ɡ' to 'g', 'ո' to 'n', 'ս' to 'u', 'ν' to 'v', 'ο' to 'o', 'α' to 'a',
            'ı' to 'i', 'ɩ' to 'l', 'ᴠ' to 'v', 'ԝ' to 'w', 'ʏ' to 'y',
        )

        fun mixedScript(label: String): Boolean = label.filter { it.isLetter() }
            .map { Character.UnicodeScript.of(it.code) }.toSet().size > 1

        /** Damerau-Levenshtein (optimal string alignment) distance. */
        fun distance(a: String, b: String): Int {
            val d = Array(a.length + 1) { IntArray(b.length + 1) }
            for (i in 0..a.length) d[i][0] = i
            for (j in 0..b.length) d[0][j] = j
            for (i in 1..a.length) for (j in 1..b.length) {
                val cost = if (a[i - 1] == b[j - 1]) 0 else 1
                d[i][j] = minOf(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
                if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1]) d[i][j] = minOf(d[i][j], d[i - 2][j - 2] + 1)
            }
            return d[a.length][b.length]
        }

        private val LINK_RE = Regex(
            "(?i)(?:https?://[^\\s<>\"']+)|(?<![@\\w.\\-])(?:[\\p{L}\\p{N}][\\p{L}\\p{N}\\-]*\\.)+\\p{L}{2,}(?::\\d{2,5})?(?:/[^\\s<>\"']*)?"
        )

        val RISKY_TLDS = setOf(
            "zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "ga", "work", "support", "rest", "cam",
            "icu", "buzz", "monster", "sbs", "cfd", "lol", "quest", "bond", "live", "cyou", "shop", "online", "site", "vip",
        )

        val SHORTENERS = setOf(
            "bit.ly", "tinyurl.com", "t.ly", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "shorturl.at", "s.id", "rebrand.ly",
            "tiny.cc", "v.gd", "shorte.st", "bl.ink", "short.io", "t2m.io", "qrco.de", "urlz.fr", "lnk.to", "surl.li",
        )

        val LURES = listOf(
            "login", "signin", "verify", "verification", "secure", "account", "update", "wallet", "unlock", "suspend",
            "kyc", "claim", "reward", "prize", "bonus", "gift", "refund", "recover", "support", "helpdesk", "parcel", "delivery",
        )

        private val SAFE_OTP = Regex("(never|do not|don't|dont|not to|na) (share|give|tell|batay)")

        private val TEXT_RULES = listOf(
            Rule(50, "Asks for a code, PIN or password",
                "No real bank, delivery company or app asks you to send them a code. Whoever gets it can take over your account.",
                Regex("(share|send|tell|forward|give|reply with|bhej|batain|batayen)[^.\\n]{0,40}(otp|code|pin|password|passcode|cvv)|" +
                    "(otp|code|pin|cvv)[^.\\n]{0,30}(share|send|bhej|batain|batayen)"), otp = true),
            Rule(50, "Asks you to install a remote-control app",
                "AnyDesk, TeamViewer and similar apps let a stranger control your phone and bank apps.",
                Regex("anydesk|teamviewer|rustdesk|quicksupport|airdroid|screen ?share")),
            Rule(35, "Says you won something",
                "Prizes you never entered for are the oldest scam there is.",
                Regex("you (have )?won|winner|congratulations|lucky draw|lottery|jackpot|inaam|mubarak ho|gift card|claim your")),
            Rule(30, "Threatens to block your account",
                "Scammers rush you with a fake threat so you don't stop to check.",
                Regex("(account|card|sim|wallet|number)[^.\\n]{0,30}(block|suspend|deactivat|clos|lock|restrict|band)")),
            Rule(30, "Asks you to update KYC or personal details",
                "Banks never ask for this over SMS or WhatsApp links. Use the official app instead.",
                Regex("\\bkyc\\b|update (your )?(details|information|cnic|pan|aadhaar|biometric)|verify (your )?(identity|account)|re-?activate")),
            Rule(30, "Unpaid delivery or customs fee",
                "Fake courier messages ask for a small fee to steal your card details.",
                Regex("(parcel|package|shipment|delivery|courier)[^.\\n]{0,50}(fee|pay|held|failed|pending|address|customs)")),
            Rule(40, "Promises easy or guaranteed money",
                "Guaranteed profit, doubling money and paid 'tasks' are investment and job scams.",
                Regex("guaranteed (profit|return)|double your|daily (profit|return|income)|earn \\$?\\d+[^.\\n]{0,20}(per|a|every) (day|hour)|" +
                    "part[- ]time job|work from home[^.\\n]{0,30}(earn|salary)|like (videos|posts)[^.\\n]{0,30}(earn|pay)|investment plan")),
            Rule(50, "'New number' or family emergency",
                "A classic: someone pretends to be family on a new number and asks for money fast.",
                Regex("(hi|hello) (mum|mom|dad|ammi|abbu)|this is my new number|mera naya number|lost my phone[^.\\n]{0,40}(send|money)")),
            Rule(35, "Government payment or subsidy offer",
                "BISP, Ehsaas, tax-refund and benefit messages with links or fees are almost always fake.",
                Regex("\\bbisp\\b|ehsaas|8171|tax refund|benefit payment|stimulus|subsidy[^.\\n]{0,30}(claim|receive|apply)")),
            Rule(25, "Asks for money by gift card, crypto or wallet transfer",
                "These payments can't be reversed, which is why scammers want them.",
                Regex("(pay|send|transfer)[^.\\n]{0,40}(gift card|itunes|google play card|bitcoin|usdt|crypto|easypaisa|jazzcash|western union)")),
            Rule(15, "Rushes you",
                "Urgency is used so you act before you think.",
                Regex("within (24|48|2|12) hours|immediately|urgent|last (warning|chance)|final notice|act now|expires today|jaldi")),
            Rule(30, "Asks you to install an app from a link",
                "Apps should come from Play Store. App files sent in messages are a main source of banking malware.",
                Regex("\\.apk\\b|install (this|the) app|download (this|the) app")),
        )
    }
}

/** A forgiving URL parser for what people paste: `paypal.com/login`, `HTTPS://Evil.xyz:8080/a`, `user@host`. */
data class Url(val scheme: String?, val userInfo: String?, val host: String, val port: Int?, val path: String, val display: String) {
    companion object {
        fun parse(raw: String): Url? {
            var s = raw.trim().trimEnd('.', ',', ';', ')', ']', '"', '\'')
            if (s.isEmpty() || s.any { it.isWhitespace() }) return null
            val schemeEnd = s.indexOf("://")
            val scheme = if (schemeEnd in 1..10) s.substring(0, schemeEnd).lowercase() else null
            if (scheme != null) s = s.substring(schemeEnd + 3)
            if (scheme != null && scheme !in setOf("http", "https")) return null
            val authEnd = s.indexOfFirst { it == '/' || it == '?' || it == '#' }.let { if (it < 0) s.length else it }
            var auth = s.substring(0, authEnd)
            val path = s.substring(authEnd)
            val at = auth.lastIndexOf('@')
            val userInfo = if (at >= 0) auth.substring(0, at) else null
            if (at >= 0) auth = auth.substring(at + 1)
            var port: Int? = null
            val colon = auth.lastIndexOf(':')
            if (colon > 0 && !auth.endsWith(']')) {
                port = auth.substring(colon + 1).toIntOrNull() ?: return null
                auth = auth.substring(0, colon)
            }
            val unicode = auth.lowercase().trimEnd('.')
            if (unicode.isEmpty()) return null
            val host = runCatching { IDN.toASCII(unicode, IDN.ALLOW_UNASSIGNED).lowercase() }.getOrNull() ?: return null
            if (host.isEmpty() || host.length > 253) return null
            return Url(scheme, userInfo, host, port, path.lowercase(), unicode)
        }
    }
}
