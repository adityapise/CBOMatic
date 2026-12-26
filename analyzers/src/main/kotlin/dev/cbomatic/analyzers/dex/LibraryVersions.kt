package dev.cbomatic.analyzers.dex

import dev.cbomatic.api.Confidence
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.Knowledge
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.Location
import dev.cbomatic.api.Usage

/**
 * Library versions from Maven metadata the build copied into the artefact (§5.8): `META-INF/maven/<group>/<artifact>/
 * pom.properties` (`version=`) and `META-INF/<group>_<artifact>.version` (AndroidX style). The group is matched against
 * knowledge `version.pomProperties`. AAB modules keep them under `root/`. `*.kotlin_module` files carry no version and
 * are not read (P08 deviation: presence already comes from package prefixes).
 */
public object LibraryVersions {
    private val POM = Regex("^(?:root/)?META-INF/maven/([^/]+)/([^/]+)/pom\\.properties$")
    private val VERSION_FILE = Regex("^(?:root/)?META-INF/([^/_]+)_([^/]+)\\.version$")

    /** A version is plain text: no spaces, no markup (it ends up in every output). */
    private val VERSION = Regex("^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$")
    public const val POM_MARKER: String = "pom"
    public const val VERSION_FILE_MARKER: String = "version-file"

    /** The entries this unit reads. */
    public fun entries(all: List<EntryRef>): List<EntryRef> = all.filter { POM.matches(it.path) || VERSION_FILE.matches(it.path) }

    public fun findings(entries: List<EntryRef>, knowledge: Knowledge, read: (EntryRef) -> ByteArray): List<LibraryFound> {
        val byGroup = knowledge.enabledLibraries.filter { it.version?.pomProperties != null }.associateBy { it.version?.pomProperties }
        return entries.sortedBy { it.display }.mapNotNull { e ->
            val pom = POM.matchEntire(e.path)
            val (group, artifact) = (pom ?: VERSION_FILE.matchEntire(e.path))?.destructured ?: return@mapNotNull null
            val lib = byGroup[group] ?: return@mapNotNull null
            val text = String(read(e), Charsets.UTF_8)
            val version = (if (pom != null) properties(text)["version"] else text.lineSequence().firstOrNull())?.trim()?.takeIf { VERSION.matches(it) }
                ?: return@mapNotNull null
            val marker = if (pom != null) "$POM_MARKER:$group/$artifact" else "$VERSION_FILE_MARKER:${group}_$artifact"
            LibraryFound(
                Location(e.display, null, null), null, Usage.CAPABILITY, Confidence.HIGH, LibraryDetector.ANALYZER, lib.name, version,
                lib.ecosystem, lib.kind, lib.provides.sorted().distinct(), lib.notes.sorted().distinct(), listOf(marker),
            )
        }
    }

    /** `key=value` lines; `#` and `!` comments skipped (enough for Maven's generated pom.properties). */
    private fun properties(text: String): Map<String, String> = text.lineSequence()
        .map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith("!") && '=' in it }
        .associate { it.substringBefore('=').trim() to it.substringAfter('=').trim() }
}
