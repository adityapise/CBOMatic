package dev.cbomatic.engine.attribute

import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.Location
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.runner.EngineJson
import kotlinx.serialization.builtins.ListSerializer
import kotlin.test.Test
import kotlin.test.assertEquals

/** R01b: the type of an owner hint decides the owner and the merge key, never the look of its text. */
class OwnerHintTest {
    private fun use(hint: OwnerHint?): AlgorithmUse = Findings.call("x", ArgValue.Runtime).copy(componentHint = hint)

    private fun owner(hint: OwnerHint?): Owner = Findings.run(listOf(use(hint))).findings.single().owner

    private fun library(name: String, hint: OwnerHint, ecosystem: String) = LibraryFound(
        Location("f", null, null), hint, Usage.CAPABILITY, Confidence.LOW, "t", name, null, ecosystem, ComponentKind.LIBRARY, emptyList(), emptyList(), emptyList(),
    )

    @Test
    fun `a code package that equals a file name stays code`() {
        assertEquals(ComponentKind.UNATTRIBUTED, owner(OwnerHint.CodePackage("libssl.so")).kind)
        assertEquals(ComponentKind.UNATTRIBUTED, owner(OwnerHint.CodePackage("manifest")).kind)
        assertEquals(ComponentKind.APP, owner(OwnerHint.CodePackage("com.example.app.X")).kind)
        val r = Findings.run(listOf(library("cronet", OwnerHint.CodePackage("org.chromium.so"), "native"))).libraries.single()
        assertEquals(null to listOf("org.chromium.so"), r.file to r.subtrees)
    }

    @Test
    fun `a native file is owned by its file name and keys its library`() {
        assertEquals(Owner(ComponentKind.NATIVE_LIB, "libfoo.so", certain = true), owner(OwnerHint.NativeFile("lib/arm64-v8a/libfoo.so")))
        assertEquals(ComponentKind.NATIVE_LIB, owner(OwnerHint.NativeFile("libfoo")).kind)
        val libs = Findings.run(
            listOf(
                library("cronet", OwnerHint.NativeFile("lib/arm64-v8a/libcronet.1.so"), "native"),
                library("cronet", OwnerHint.NativeFile("lib/x86_64/libcronet.1.so"), "native"),
                library("cronet", OwnerHint.NativeFile("lib/x86_64/libcronet.2.so"), "native"),
            ),
        ).libraries
        assertEquals(listOf("libcronet.1.so", "libcronet.2.so"), libs.map { it.file })
        assertEquals(listOf(emptyList<String>(), emptyList()), libs.map { it.subtrees })
    }

    @Test
    fun `a script bundle is never a native library, also when its path ends in so`() {
        assertEquals(ComponentKind.APP, owner(OwnerHint.ScriptBundle("assets/www/a.so")).kind)
        val marker = library("crypto-js", OwnerHint.ScriptBundle("assets/www/libcrypto.so"), "js")
        val r = Findings.run(listOf(marker))
        assertEquals(ComponentKind.LIBRARY to null, r.findings.single().owner.let { it.kind to it.file })
        assertEquals("crypto-js" to null, r.libraries.single().let { it.name to it.file })
    }

    @Test
    fun `configuration and no hint belong to the app`() {
        assertEquals(ComponentKind.APP to "com.example.app", owner(OwnerHint.Config("signing")).let { it.kind to it.name })
        assertEquals(ComponentKind.APP, owner(null).kind)
        val merged = Findings.run(listOf(library("okhttp", OwnerHint.Config("manifest"), "native"))).libraries.single()
        assertEquals(null to emptyList<String>(), merged.file to merged.subtrees)
    }

    @Test
    fun `all four hint types survive the spool`() {
        val findings: List<RawFinding> = listOf(
            OwnerHint.CodePackage("com.example.app.X"), OwnerHint.NativeFile("lib/arm64-v8a/libfoo.so"),
            OwnerHint.ScriptBundle("assets/index.android.bundle"), OwnerHint.Config("manifest"), null,
        ).map(::use)
        val serializer = ListSerializer(RawFinding.serializer())
        assertEquals(findings, EngineJson.json.decodeFromString(serializer, EngineJson.json.encodeToString(serializer, findings)))
    }
}
