package dev.cbomatic.analyzers.coverage

import dev.cbomatic.analyzers.manifest.ComponentKind
import dev.cbomatic.analyzers.manifest.ManifestSet

/**
 * Manifest ↔ DEX (§5.7, A.15 `MANIFEST-CLASSES-MISSING`): the `Application` class and the activity, service, receiver
 * and provider classes of every manifest (enabled ones) that no ART-chain DEX file defines. Activity aliases name an
 * activity, not a class, and are skipped. Classes of the Android platform itself (`android.*`, `java.*`, `javax.*`,
 * `dalvik.*`), such as the stock `android.app.Application` that the Flutter template names, live in the OS, never in the
 * app's DEX, and are skipped too.
 */
public object ManifestDexCheck {
    /**
     * [needCode]: classes that need code; [missing] of them not defined, sorted; [manifests] that declare a missing one;
     * [critical]: the missing ones that are an `Application` class, a launcher activity or the target of an enabled
     * launcher alias (A.15, changed 26 Dec 2026).
     */
    public data class Result(val needCode: Int, val missing: List<String>, val manifests: List<String>, val critical: List<String> = emptyList())

    /** [defined]: dotted classes of every ART-chain DEX file; null when a chain DEX file was not read (no check then). */
    public fun check(manifests: ManifestSet?, defined: Set<String>?): Result {
        val models = manifests?.byContainer?.values.orEmpty()
        val byManifest = models.associate { m ->
            m.manifestEntry to (listOfNotNull(m.model.applicationClass) +
                m.model.components.filter { it.enabled && it.kind != ComponentKind.ACTIVITY_ALIAS }.map { it.className }).toSortedSet()
        }.mapValues { (_, names) -> names.filterNot(::isPlatformClass).toSortedSet() }
        val need = byManifest.values.flatten().toSortedSet()
        if (defined == null) return Result(need.size, emptyList(), emptyList())
        val missing = need.filter { it !in defined }
        val where = byManifest.filterValues { names -> names.any { it in missing } }.keys.sorted()
        val entryPoints = models.flatMap { listOfNotNull(it.model.applicationClass) + it.model.launcherActivities + it.model.launcherAliasTargets }.toSet()
        return Result(need.size, missing, where, missing.filter { it in entryPoints })
    }

    private val platformPrefixes = listOf("android.", "java.", "javax.", "dalvik.")

    /** True for a class the Android platform provides (not `androidx.`, which apps ship in their own DEX). */
    internal fun isPlatformClass(name: String): Boolean = platformPrefixes.any { name.startsWith(it) }
}
