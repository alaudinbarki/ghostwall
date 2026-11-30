package app.ghostwall.core

/**
 * Signs that something is inspecting or changing Ghostwall while it runs. Reads the text of
 * /proc/self/maps and /proc/self/status (passed in, so this is unit tested without Android).
 */
object Tamper {
    /** Libraries that hooking and instrumentation tools load into an app. */
    private val HOOK_MARKERS = listOf(
        "frida", "gum-js-loop", "gadget",       // Frida
        "xposed", "lsposed", "edxposed",        // Xposed family
        "substrate", "libriru", "zygisk",       // Substrate, Riru, Zygisk modules
    )

    /** Hooking tools found in the memory map, by name (lines are scanned one at a time). */
    fun hooksIn(mapsLines: Sequence<String>): Set<String> {
        val found = LinkedHashSet<String>()
        for (line in mapsLines) {
            val l = line.lowercase()
            for (m in HOOK_MARKERS) if (m in l) found += m
        }
        return found
    }

    /** PID of a debugger attached to this process (0 = none). */
    fun tracerPid(statusText: String): Int =
        statusText.lineSequence().firstOrNull { it.startsWith("TracerPid:") }
            ?.substringAfter(':')?.trim()?.toIntOrNull() ?: 0
}
