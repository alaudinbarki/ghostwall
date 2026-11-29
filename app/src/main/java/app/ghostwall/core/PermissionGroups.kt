package app.ghostwall.core

/**
 * Sensitive access grouped the way people think about it. GrapheneOS adds per-app toggles and
 * scopes for these; on a normal phone the next best thing is seeing who holds each one, so you
 * can revoke it. Built from scan results: no extra system calls.
 */
enum class AccessGroup(vararg val permissions: String) {
    CAMERA("CAMERA"),
    MICROPHONE("RECORD_AUDIO"),
    LOCATION("ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION"),
    BACKGROUND_LOCATION("ACCESS_BACKGROUND_LOCATION"),
    CONTACTS("READ_CONTACTS", "WRITE_CONTACTS"),
    SMS("READ_SMS", "RECEIVE_SMS", "SEND_SMS", "RECEIVE_MMS"),
    CALLS("READ_CALL_LOG", "WRITE_CALL_LOG", "PROCESS_OUTGOING_CALLS"),
    PHONE("READ_PHONE_STATE", "READ_PHONE_NUMBERS", "CALL_PHONE", "ANSWER_PHONE_CALLS"),
    FILES("READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO",
        "READ_MEDIA_AUDIO", "MANAGE_EXTERNAL_STORAGE"),
    CALENDAR("READ_CALENDAR", "WRITE_CALENDAR"),
    BODY("BODY_SENSORS", "BODY_SENSORS_BACKGROUND", "ACTIVITY_RECOGNITION"),
    NEARBY("BLUETOOTH_SCAN", "BLUETOOTH_CONNECT", "NEARBY_WIFI_DEVICES", "UWB_RANGING"),
    OVERLAY("SYSTEM_ALERT_WINDOW"),
    INSTALL_APPS("REQUEST_INSTALL_PACKAGES");

    private val full = permissions.map { "android.permission.$it" }.toSet()

    fun heldBy(granted: Set<String>) = granted.any { it in full }

    companion object {
        /** Groups an app holds, from its granted permissions. */
        fun of(granted: Set<String>): List<AccessGroup> = entries.filter { it.heldBy(granted) }

        /** Groups worth a second look when the app has not been used for a long time. */
        val SENSITIVE = setOf(CAMERA, MICROPHONE, LOCATION, BACKGROUND_LOCATION, CONTACTS, SMS, CALLS, FILES, BODY)
    }
}

object UnusedApps {
    const val UNUSED_DAYS = 45

    /**
     * Non-system apps not opened for [UNUSED_DAYS] days that still hold sensitive access.
     * [lastUsed] maps package to last-used epoch millis (0 / missing = never, in the window).
     */
    fun find(apps: List<AppFacts>, lastUsed: Map<String, Long>, now: Long): List<Pair<AppFacts, List<AccessGroup>>> {
        val cutoff = now - UNUSED_DAYS * 24L * 3_600_000
        return apps.asSequence()
            .filter { !it.isSystem && it.hasLauncherIcon }
            .filter { (lastUsed[it.packageName] ?: 0L) < cutoff }
            .map { it to AccessGroup.of(it.grantedPermissions).filter { g -> g in AccessGroup.SENSITIVE } }
            .filter { it.second.isNotEmpty() }
            .sortedByDescending { it.second.size }
            .toList()
    }
}
