package app.ghostwall.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class LinkCheckTest {
    // The real bundled data, so these tests also catch mistakes in the asset files.
    private val psl = PublicSuffixes(File("src/main/assets/public_suffix.txt").readLines().asSequence())
    private val brands = Brands(File("src/main/assets/brands.txt").readLines().asSequence())

    private fun idx(vararg d: String) = HashIndex.of(d.map { HashIndex.fnv(it) }.toLongArray())
    private val lists = Lists(listOf(
        NamedList("phishing", true, idx("known-phish.com"), wildcard = false),
        NamedList("threat", true, idx("malware-cdn.net"), wildcard = true),
        NamedList("ads", false, idx("ads.tracker.com"), wildcard = false),
    ))
    private val c = LinkChecker(psl, brands, lists)

    private fun link(s: String) = c.checkLink(s)!!
    private fun titles(r: LinkReport) = r.findings.joinToString(" | ") { it.title }

    @Test fun publicSuffixes() {
        assertEquals("paypal.com", psl.registrable("www.login.paypal.com"))
        assertEquals("shop.co.uk", psl.registrable("a.b.shop.co.uk"))
        assertEquals("example.com.pk", psl.registrable("x.example.com.pk"))
        assertNull(psl.registrable("co.uk"))
        assertNull(psl.registrable("readme.txtx"))
        assertEquals("www.ck", psl.registrable("www.ck"))          // exception rule !www.ck
        assertEquals("a.b.ck", psl.registrable("x.a.b.ck"))        // wildcard rule *.ck
    }

    @Test fun officialSitesAreRecognised() {
        for (u in listOf("https://www.paypal.com/signin", "accounts.google.com", "https://google.com.pk", "wa.me/123")) {
            val r = link(u)
            assertEquals(u + ": " + titles(r), LinkVerdict.OFFICIAL, r.verdict)
        }
    }

    @Test fun warningsFirstThenStrongestGoodSign() {
        assertEquals("Official PayPal address", link("https://www.paypal.com").findings.first().title)
        val r = link("http://paypa1.com")
        assertTrue(r.findings.first().weight > 0)
    }

    @Test fun ordinarySiteHasNoSigns() {
        assertEquals(LinkVerdict.NO_SIGNS, link("https://en.wikipedia.org/wiki/Android").verdict)
        assertEquals(LinkVerdict.NO_SIGNS, link("example.org/blog").verdict)
    }

    @Test fun lookAlikeSpelling() {
        for (u in listOf("paypa1.com", "rnicrosoft.com/login", "https://amazom.com", "faceb00k-security.com", "https://www.netfl1x.net")) {
            val r = link(u)
            assertEquals(u + ": " + titles(r), LinkVerdict.DANGEROUS, r.verdict)
            assertTrue(u, r.findings.any { it.title.startsWith("Look-alike") || it.title.startsWith("Uses the name") })
        }
    }

    @Test fun brandHiddenInSubdomain() {
        val r = link("http://paypal.com.secure-login.xyz/verify")
        assertEquals(LinkVerdict.DANGEROUS, r.verdict)
        assertEquals("secure-login.xyz", r.site)
        assertTrue(titles(r), r.findings.first().title == "Pretends to be PayPal")
    }

    @Test fun brandNameInOtherDomain() {
        val r = link("https://jazzcash-reward.com/claim")
        assertTrue(titles(r), r.verdict >= LinkVerdict.SUSPICIOUS)
        assertTrue(titles(r), r.findings.any { it.title.startsWith("Uses the name JazzCash") })
    }

    @Test fun shortBrandNeedsBaitWord() {
        assertTrue(link("dhl-parcel-fee.top").findings.any { it.title.contains("DHL") })
        assertFalse(link("startups.com").findings.any { it.title.contains("UPS") })
        assertFalse(link("my-ups-and-downs.org").findings.any { it.title.contains("UPS") })
    }

    @Test fun homographWithCyrillicLetters() {
        val r = link("https://аpple.com/") // first letter is Cyrillic а
        assertEquals(titles(r), LinkVerdict.DANGEROUS, r.verdict)
        assertTrue(titles(r), r.findings.any { it.title == "Mixes letters from different alphabets" })
    }

    @Test fun addressTricks() {
        assertTrue(titles(link("https://www.google.com@evil.com/x")), link("https://www.google.com@evil.com/x").findings.any { it.title.startsWith("Hides the real address") })
        assertTrue(link("http://185.22.11.9/login").verdict >= LinkVerdict.SUSPICIOUS)
        assertTrue(link("bit.ly/3xYz").findings.any { it.title.startsWith("Short link") })
        assertTrue(link("https://files.example.org/update.apk").findings.any { it.title.startsWith("Downloads an Android app") })
    }

    @Test fun blocklists() {
        assertEquals(LinkVerdict.DANGEROUS, link("https://known-phish.com/a").verdict)
        assertEquals(LinkVerdict.DANGEROUS, link("cdn3.malware-cdn.net").verdict) // wildcard list covers subdomains
        val ad = link("ads.tracker.com")
        assertEquals(LinkVerdict.NO_SIGNS, ad.verdict)
        assertTrue(ad.findings.any { it.title == "On the ads list" })
    }

    @Test fun scamMessage() {
        val sms = "Dear customer, your HBL account will be blocked within 24 hours. Update KYC now: hbl-verify.top/kyc and share the OTP with our agent."
        val r = c.checkMessage(sms)
        assertEquals(LinkVerdict.DANGEROUS, r.verdict)
        val t = r.text.map { it.title }
        assertTrue(t.toString(), "Asks for a code, PIN or password" in t)
        assertTrue(t.toString(), "Threatens to block your account" in t)
        assertEquals(1, r.links.size)
        assertEquals("hbl-verify.top", r.links[0].site)
    }

    @Test fun genuineOtpMessageIsNotFlagged() {
        val r = c.checkMessage("123456 is your Google verification code. Never share this code with anyone.")
        assertEquals(LinkVerdict.NO_SIGNS, r.verdict)
        assertTrue(r.text.any { it.weight < 0 })
    }

    @Test fun moneyScams() {
        assertEquals(LinkVerdict.DANGEROUS, c.checkMessage("Hi mum, this is my new number. Lost my phone, can you send money urgent?").verdict)
        assertTrue(c.checkMessage("Congratulations! You have won Rs 50,000 in the BISP lucky draw").verdict >= LinkVerdict.SUSPICIOUS)
        assertTrue(c.checkMessage("Part-time job: like videos on YouTube and earn $300 per day").verdict >= LinkVerdict.SUSPICIOUS)
        assertEquals(LinkVerdict.NO_SIGNS, c.checkMessage("See you at 7 at the cafe, bring the book").verdict)
    }

    @Test fun extractsLinksButNotEmailsOrAbbreviations() {
        val found = c.extractLinks("Mail me at ali@paypal.com, e.g. visit https://example.org/a?b=1. Or www.test.co.uk.")
        assertEquals(listOf("https://example.org/a?b=1", "www.test.co.uk"), found)
        assertTrue(c.checkMessage("e.g. this, i.e. that").links.isEmpty())
    }

    @Test fun rejectsNonWebSchemesAndGarbage() {
        assertNull(c.checkLink("javascript:alert(1)"))
        assertNull(c.checkLink("ftp://example.com"))
        assertNull(c.checkLink("not a link"))
        assertNull(c.checkLink("photo.jpgx"))
    }

    @Test fun skeletonAndDistance() {
        assertEquals("paypal", LinkChecker.skeleton("paypa1"))
        assertEquals("microsoft", LinkChecker.skeleton("rnicrosoft"))
        assertEquals(1, LinkChecker.distance("amazon", "amazom"))
        assertEquals(1, LinkChecker.distance("paypal", "paypla"))
    }
}
