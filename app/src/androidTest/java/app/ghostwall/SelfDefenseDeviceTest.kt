package app.ghostwall

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.ghostwall.audit.Check
import app.ghostwall.audit.Level
import app.ghostwall.guard.SelfDefense
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Runs Ghostwall's self-checks on a real device and checks they come out clean there. */
@RunWith(AndroidJUnit4::class)
class SelfDefenseDeviceTest {
    @Test fun cleanDeviceReportsNoTamperingAndTrustedDefaults() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val out = ArrayList<Check>()
        SelfDefense.checks(ctx, out)
        val titles = out.map { "${it.level}: ${it.title}" }
        println("self-checks: $titles")
        assertTrue("expected the no-tampering result, got $titles",
            out.any { it.level == Level.OK && it.title == ctx.getString(R.string.self_clean) })
        // The emulator's keyboard, SMS and phone apps are system apps: none should be flagged.
        assertTrue("unexpected risk: $titles", out.none { it.level == Level.RISK })
    }
}
