package dev.cbomatic.outputs.cyclonedx

import dev.cbomatic.api.UnobservableReason
import java.util.Locale
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject

/** A CycloneDX `properties` list: sorted by name, then value, distinct (A.8). Values must already be sanitised. */
internal class CdxProps {
    private val entries = sortedSetOf(compareBy<Pair<String, String>>({ it.first }, { it.second }))

    /** Adds `cbomatic:<name>` = [value]. */
    fun dc(name: String, value: String) {
        entries += PREFIX + name to value
    }

    /** Adds a property with its full [name] (already prefixed). */
    fun raw(name: String, value: String) {
        entries += name to value
    }

    /** True when a property with the full [name] exists. */
    fun has(name: String): Boolean = entries.any { it.first == name }

    /** `cbomatic:unobservable:<field>` = kebab-case [reason]; a field already marked keeps its first reason. */
    fun unobservable(field: String, reason: UnobservableReason) {
        val name = "${PREFIX}unobservable:$field"
        if (!has(name)) entries += name to kebab(reason)
    }

    fun isEmpty(): Boolean = entries.isEmpty()

    fun json(): JsonArray = JsonArray(
        entries.map { (n, v) ->
            buildJsonObject {
                put("name", JsonPrimitive(n))
                put("value", JsonPrimitive(v))
            }
        },
    )

    companion object {
        const val PREFIX: String = "cbomatic:"

        /** `UPPER_SNAKE` enum constant → kebab-case output spelling (`NOT_IN_ARTEFACT` → `not-in-artefact`). */
        fun kebab(e: Enum<*>): String = e.name.lowercase(Locale.ROOT).replace('_', '-')
    }
}
