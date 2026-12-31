package dev.cbomatic.analyzers.tls

import dev.cbomatic.api.NscDefaults
import dev.cbomatic.api.PlatformTlsRange

/** The cleartext default for one app (A.19): [permitted] on API 28+ devices, and the older devices that still permit it. */
public data class CleartextDefault(val permitted: Boolean, val permittedOnOlderDevices: IntRange?)

/**
 * Platform defaults by SDK level (A.19, M0-10 F7/F13), all values from `defaults.yaml` `nscDefaults`. Never claims a
 * TLS version for the platform stack: it only renders the range the device's Android version implies (NFR-9).
 */
public class PlatformDefaults(private val d: NscDefaults) {
    /**
     * Cleartext when the NSC does not set it: an explicit `usesCleartextTraffic` decides only when there is no NSC
     * ([nscPresent] false); otherwise by targetSdk, and with targetSdk ≥ 28 only on API 28+ devices.
     */
    public fun cleartext(minSdk: Int?, targetSdk: Int?, usesCleartextTraffic: Boolean?, nscPresent: Boolean): CleartextDefault {
        if (!nscPresent && usesCleartextTraffic != null && (targetSdk ?: 0) < d.usesCleartextIgnoredFromTargetSdk) {
            return CleartextDefault(usesCleartextTraffic, null)
        }
        if ((targetSdk ?: 0) < d.cleartextDefaultOffFromTargetSdk) return CleartextDefault(true, null)
        val lastOld = d.cleartextDefaultOffFromDeviceApi - 1
        val older = minSdk?.takeIf { it <= lastOld }?.let { it..lastOld }
        return CleartextDefault(false, older)
    }

    /** Whether `usesCleartextTraffic` of an app of this targetSdk counts at all. */
    public fun usesCleartextCounts(targetSdk: Int?): Boolean = (targetSdk ?: 0) < d.usesCleartextIgnoredFromTargetSdk

    /** User CAs are trusted by default in release builds only below this targetSdk. */
    public fun userCaTrustedByDefault(targetSdk: Int?): Boolean = (targetSdk ?: 0) < d.userCaDefaultOffFromTargetSdk

    /**
     * The A.19 `platformRange` text for devices from [minSdk] up: `Android API 24–36: TLS 1.0–1.2 on API 24–28, 1.0–1.3
     * on API 29–34, 1.2–1.3 on API 35+; on API 29–34 the minimum can be 1.2 with an updated Conscrypt module`. Adjacent
     * ranges with the same ends are joined. Devices below the table: "lower bound unknown".
     */
    public fun platformRange(minSdk: Int?, targetSdk: Int?): String {
        val first = d.platformTls.first().fromApi
        val from = minSdk ?: first
        val clipped = d.platformTls.filter { r -> r.toApi.let { it == null || it >= from } }.map { r -> r.copy(fromApi = maxOf(r.fromApi, from)) }
        val joined = mutableListOf<PlatformTlsRange>()
        for (r in clipped) {
            val last = joined.lastOrNull()
            if (last != null && last.min == r.min && last.max == r.max) {
                joined[joined.size - 1] = last.copy(toApi = r.toApi, conscryptUpdatable = last.conscryptUpdatable || r.conscryptUpdatable)
            } else {
                joined += r
            }
        }
        val segments = joined.mapIndexed { i, r ->
            (if (i == 0) "TLS " else "") + "${short(r.min)}–${short(r.max)} on API ${apis(r.fromApi, r.toApi)}"
        }
        val head = "Android API ${minSdk ?: "?"}–${targetSdk ?: "?"}: "
        val notes = buildList {
            joined.filter { it.conscryptUpdatable }.forEach { r ->
                val newest = d.platformTls.last()
                add("on API ${apis(r.fromApi, r.toApi)} the minimum can be ${short(newest.min)} with an updated Conscrypt module")
            }
            if (minSdk == null) add("minSdk unknown: lower bound unknown")
            if (minSdk != null && minSdk < first) add("API $minSdk–${first - 1}: lower bound unknown")
        }
        return head + segments.joinToString(", ") + notes.joinToString("") { "; $it" }
    }

    private fun apis(from: Int, to: Int?): String = when (to) {
        null -> "$from+"
        from -> "$from"
        else -> "$from–$to"
    }

    public companion object {
        /** `TLSv1` → `1.0`, `TLSv1.2` → `1.2`. */
        public fun short(v: String): String = v.removePrefix("TLSv").let { if ('.' in it) it else "$it.0" }
    }
}
