package dev.cbomatic.analyzers.manifest

import java.security.MessageDigest

/**
 * Canonical manifest hash for provenance (§6.3, P05 decision 7): SHA-256 of sorted UTF-8 lines
 * `component|<kind>|<class>|<enabled>`, `permission|<name>`, `nsc|@xml/<name>`, joined by `\n`.
 * Attribute order, file paths and unrelated attributes do not change it.
 */
public object CanonicalManifestHash {
    public fun lines(m: ManifestModel): List<String> = buildList {
        m.components.forEach { add("component|${it.kind.name.lowercase()}|${it.className}|${it.enabled}") }
        m.permissions.forEach { add("permission|$it") }
        m.networkSecurityConfig?.let { add("nsc|$it") }
    }.sorted()

    public fun of(m: ManifestModel): String =
        MessageDigest.getInstance("SHA-256").digest(lines(m).joinToString("\n").toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
}
