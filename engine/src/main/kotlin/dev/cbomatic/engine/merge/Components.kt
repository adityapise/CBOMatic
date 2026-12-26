package dev.cbomatic.engine.merge

import dev.cbomatic.api.BomRefs
import dev.cbomatic.api.Component
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.engine.attribute.DetectedLibrary
import dev.cbomatic.engine.attribute.Owner

/** What the policy engine needs about a component besides [Component]: knowledge name and markers (A.4 componentNote keys). */
public data class ComponentFacts(val component: Component, val library: String?, val markers: List<String>)

/**
 * Turns attributor owners into components (§6.1, A.2 component refs). Native-library components are keyed by (library
 * name, file name) (§5.6, Appendix I #36): copies of one file in several ABIs or config splits share one component; the
 * same library name in two different files stays two components, each with its own version, named `<display> (<file>)`.
 */
internal class ComponentTable(
    private val appName: String,
    private val appVersion: String?,
    libraries: List<DetectedLibrary>,
    private val cronet: CronetNote,
) {
    private data class Key(val kind: ComponentKind, val name: String, val version: String?)

    private class Entry(val ref: String, val key: Key,val library: String?, val ecosystem: String?) {
        val capabilities = sortedSetOf<String>()
        val markers = sortedSetOf<String>()
    }

    private val entries = sortedMapOf<String, Entry>()
    private val detected = libraries.associateBy { it.name to it.file }

    init {
        libraries.forEach { l ->
            val e = entry(Owner(l.kind, l.display, l.version, l.name, l.file))
            e.capabilities += l.provides
            e.markers += l.markers
        }
    }

    /** The component ref of [owner], created on first use; always the same instance, as every occurrence keeps it. */
    fun ref(owner: Owner): String = entry(owner).ref

    /** Adds a capability label (an asset kept only as a capability, §5.1.3) to the component [ref]. */
    fun addCapability(ref: String, label: String) {
        entries[ref]?.capabilities?.add(label)
    }

    /** Adds a code-derived marker (e.g. `KEYSTORE_CONST_PW`, A.4 componentNote key `markers`) to the component [ref]. */
    fun addMarker(ref: String, marker: String) {
        entries[ref]?.markers?.add(marker)
    }

    /** Component kind of [ref]; UNATTRIBUTED for an unknown ref. */
    fun kind(ref: String): ComponentKind = entries[ref]?.key?.kind ?: ComponentKind.UNATTRIBUTED

    fun facts(): List<ComponentFacts> = entries.map { (ref, e) ->
        val caps = e.capabilities.toMutableSet()
        cronet.capability(e.library, e.key.version)?.let { caps += it }
        ComponentFacts(Component(ref, e.key.kind, e.key.name, e.key.version, null, e.ecosystem, caps.sorted()), e.library, e.markers.toList())
    }

    private fun entry(owner: Owner): Entry {
        val name = when (owner.kind) {
            ComponentKind.APP -> appName
            ComponentKind.UNATTRIBUTED -> UNATTRIBUTED
            else -> if (owner.file != null && owner.kind != ComponentKind.NATIVE_LIB) "${owner.name} (${owner.file})" else owner.name.ifEmpty { owner.kind.name.lowercase() }
        }
        val version = if (owner.kind == ComponentKind.APP) appVersion else owner.version
        val key = Key(owner.kind, name, version)
        val ref = BomRefs.componentRef(key.kind, key.name, key.version)
        return entries.getOrPut(ref) {
            val lib = owner.library?.let { detected[it to owner.file] ?: detected[it to null] }
            Entry(ref, key, owner.library, lib?.ecosystem ?: ecosystem(owner.kind))
        }
    }

    private fun ecosystem(kind: ComponentKind): String? = when (kind) {
        ComponentKind.NATIVE_LIB -> NATIVE
        ComponentKind.PROTECTOR, ComponentKind.PLATFORM -> null
        else -> ANDROID
    }

    private companion object {
        const val UNATTRIBUTED = "unattributed"
        const val NATIVE = "native"
        const val ANDROID = "android"
    }
}

/**
 * The Cronet note deferred from P10 (Appendix I #37, M0-11 Table F9-4): Cronet bundles BoringSSL with X25519MLKEM768 on
 * by default from Chromium [fromMajor]. It is a CAPABILITY on the Cronet component only, never HYBRID use (§5.6): the
 * version comes from the file name, and whether a connection uses the hybrid group cannot be seen statically.
 */
public class CronetNote(private val fromMajor: Int) {
    /** The capability text for a component of knowledge library [library] at [version]; null when it does not apply. */
    public fun capability(library: String?, version: String?): String? {
        if (library != CRONET) return null
        val major = version?.substringBefore('.')?.toIntOrNull() ?: return null
        return if (major >= fromMajor) text else null
    }

    public val text: String =
        "X25519MLKEM768 on by default in this Cronet version (Chromium $fromMajor or later); use per connection not determinable statically"

    public companion object {
        public const val CRONET: String = "cronet"
    }
}
