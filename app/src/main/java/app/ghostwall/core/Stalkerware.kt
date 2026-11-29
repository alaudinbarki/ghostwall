package app.ghostwall.core

/**
 * Known stalkerware, from Echap's public indicators (CC BY 4.0), bundled as a small asset.
 * Matches by package name and by signing-certificate SHA-1. The certificate match survives
 * renames: a stalkerware vendor can change the app's name and package, but not easily the key
 * it signs with.
 */
class StalkerwareIndex private constructor(
    private val byPackage: Map<String, String>,
    private val byCert: Map<String, String>,
) {
    val families: Int get() = (byPackage.values + byCert.values).toSet().size

    /** Family name if [pkg] or any of [certSha1Hex] (uppercase hex) is a known indicator. */
    fun match(pkg: String, certSha1Hex: Collection<String>): String? =
        byPackage[pkg] ?: certSha1Hex.firstNotNullOfOrNull { byCert[it.uppercase()] }

    companion object {
        val EMPTY = StalkerwareIndex(emptyMap(), emptyMap())

        /** Lines: name TAB type TAB packages(comma) TAB certs(comma); '#' lines are comments. */
        fun parse(text: String): StalkerwareIndex {
            val pk = HashMap<String, String>(1024)
            val certs = HashMap<String, String>(512)
            for (line in text.lineSequence()) {
                if (line.isBlank() || line.startsWith('#')) continue
                val f = line.split('\t')
                if (f.size < 4) continue
                val name = f[0]
                f[2].split(',').filter { it.isNotBlank() }.forEach { pk[it.trim()] = name }
                f[3].split(',').filter { it.length == 40 }.forEach { certs[it.trim().uppercase()] = name }
            }
            return StalkerwareIndex(pk, certs)
        }
    }
}
