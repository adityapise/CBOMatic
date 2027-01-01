package dev.cbomatic.engine.knowledge

import dev.cbomatic.api.CbomaticInternalException
import dev.cbomatic.api.Framework
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.assertFailsWith

/** A.16: every knowledge file loads strictly and every entry has a source and an allowed licence. */
class KnowledgeFilesTest {
    private val bundled = KnowledgeFilesTest::class.java.classLoader

    private fun file(name: String): ByteArray = bundled.getResourceAsStream("cbomatic/knowledge/$name")!!.use { it.readBytes() }

    /** Loads the bundled files with [name] replaced by [text]. */
    private fun loadWith(name: String, text: String) = KnowledgeLoader.load { if (it == name) text.toByteArray() else file(it) }

    private fun fails(name: String, text: String): String = assertFailsWith<CbomaticInternalException> { loadWith(name, text) }.message.orEmpty()

    @Test
    fun `the bundled files load and hold the A16 seeds`() {
        val k = KnowledgeLoader.bundled()
        assertEquals(
            listOf("androidx-security-crypto", "bouncy-castle", "conscrypt", "cronet", "dropbox-sdk", "firebase", "flutter", "h2", "ktor", "npci-cl", "okhttp", "play-services-dynamite", "react-native", "retrofit", "safetynet", "sqlcipher", "tink"),
            k.libraries.map { it.name }.sorted(),
        )
        assertFalse(k.libraries.single { it.name == "npci-cl" }.enabled, "disabled until M0 F9")
        assertTrue(k.protectors.isEmpty(), "v0.1 works with an empty protector list")
        assertEquals(4, k.hashAllowlist.size)
        assertEquals(9, k.jsMarkers.size)
        assertEquals(listOf("0x7109871a", "0xf05368c0", "0x1b93ad61", "0x70e1c89f"), k.signingBlocks.blocks.filter { it.kind == "signature" }.map { it.id })
        assertEquals("0x0501", k.signingBlocks.signatureAlgorithms.single().id)
        assertFalse(k.nativeFingerprints.fingerprints.single { it.name == "ring" }.enabled)
        assertEquals("Apache-2.0", k.libraries.single { it.name == "conscrypt" }.licence)
    }

    @Test
    fun `frameworks yaml holds the section 5_7 frameworks and the M0-11 dotnet store layouts`() {
        val f = KnowledgeLoader.bundled().frameworks
        assertEquals(listOf("capacitor", "cordova", "dotnet", "flutter", "react-native", "unity"), f.frameworks.map { it.name }.sorted())
        assertEquals(Framework.entries.toSet(), f.frameworks.map { it.framework }.toSet())
        val store = f.dotnetAssemblyStore!!
        assertEquals(Triple("XABA", "XALZ", 0x4000), Triple(store.magic, store.compressedMagic, store.payloadOffset))
        assertTrue(store.entries.any { it.glob == "lib/*/libassembly-store.so" && it.container == "elf-0x4000-or-symbol" })
        assertTrue((f.frameworks.map { it.source to it.licence } + (store.source to store.licence)).all { (s, l) -> s.isNotBlank() && l in KnowledgeLoader.LICENCES })
        val base = "schemaVersion: 1\ndotnetAssemblyStore: null\nframeworks:\n  - { framework: FLUTTER, name: f, source: own, licence: own, "
        assertTrue("bad glob" in fails(KnowledgeLoader.FRAMEWORKS, base + "markers: [\"lib/**x/a.so\"] }"))
        assertTrue("needs markers or codeEntries" in fails(KnowledgeLoader.FRAMEWORKS, base + "markers: [] }"))
        assertTrue("colour" in fails(KnowledgeLoader.FRAMEWORKS, base + "markers: [\"a\"], colour: red }"))
    }

    @Test
    fun `every entry of every file has a non-blank source and an allowed licence`() {
        val k = KnowledgeLoader.bundled()
        val pairs = k.libraries.map { it.source to it.licence } + k.protectors.map { it.source to it.licence } +
            k.hashAllowlist.map { it.source to it.licence } + k.jsMarkers.map { it.source to it.licence } +
            k.nativeFingerprints.fingerprints.map { it.source to it.licence } + listOfNotNull(k.nativeFingerprints.pqcMarkers?.let { it.source to it.licence }) +
            k.signingBlocks.blocks.map { it.source to it.licence } + k.signingBlocks.v3Attributes.map { it.source to it.licence } +
            k.signingBlocks.signatureAlgorithms.map { it.source to it.licence } + k.tlsContextNames.names.map { it.source to it.licence }
        assertTrue(pairs.size > 40)
        assertTrue(pairs.all { (s, l) -> s.isNotBlank() && l in KnowledgeLoader.LICENCES })
    }

    @Test
    fun `an unknown field is an error in every file`() {
        val withExtra = mapOf(
            KnowledgeLoader.LIBRARIES to "- { name: x, display: X, kind: LIBRARY, ecosystem: android, packagePrefixes: [\"x.\"], colour: red, source: own, licence: own }",
            KnowledgeLoader.PROTECTORS to "- { name: p, classPrefixes: [\"p.\"], colour: red, source: own, licence: own }",
            KnowledgeLoader.HASH_ALLOWLIST to "- { classPrefix: \"a.\", reason: r, colour: red, source: own, licence: own }",
            KnowledgeLoader.JS_MARKERS to "- { library: j, markers: [J], colour: red, source: own, licence: own }",
            KnowledgeLoader.NATIVE_FINGERPRINTS to "fingerprints: []\npqcMarkers: null\ncolour: red",
            KnowledgeLoader.SIGNING_BLOCKS to "schemaVersion: 1\nblocks: []\nv3Attributes: []\nsignatureAlgorithms: []\ncolour: red",
            KnowledgeLoader.TLS_CONTEXT_NAMES to "schemaVersion: 1\nnames: []\ncolour: red",
        )
        for ((name, text) in withExtra) assertTrue("colour" in fails(name, text), name)
    }

    @Test
    fun `a missing source or a GPL licence is an error`() {
        assertTrue("source" in fails(KnowledgeLoader.HASH_ALLOWLIST, "- { classPrefix: \"a.\", reason: r, licence: own }"))
        assertTrue("GPL-3.0" in fails(KnowledgeLoader.JS_MARKERS, "- { library: j, markers: [J], source: apkid, licence: GPL-3.0 }"))
        assertTrue("source" in fails(KnowledgeLoader.LIBRARIES, "- { name: x, display: X, kind: LIBRARY, ecosystem: android, packagePrefixes: [\"x.\"], source: \" \", licence: own }"))
    }

    @Test
    fun `cross-field checks`() {
        val lib = "{ display: X, kind: LIBRARY, ecosystem: android, source: own, licence: own"
        assertTrue("kebab" in fails(KnowledgeLoader.LIBRARIES, "- { name: Bad_Name, packagePrefixes: [\"x.\"], ${lib.drop(2)} }"))
        assertTrue("end with" in fails(KnowledgeLoader.LIBRARIES, "- { name: x, packagePrefixes: [\"x\"], ${lib.drop(2)} }"))
        assertTrue("detection" in fails(KnowledgeLoader.LIBRARIES, "- { name: x, ${lib.drop(2)} }"))
        assertTrue("group 1" in fails(KnowledgeLoader.LIBRARIES, "- { name: x, strings: [s], version: { string: \"v.*\" }, ${lib.drop(2)} }"))
        assertTrue("duplicate BC" in fails(KnowledgeLoader.LIBRARIES, "- { name: x, providerNames: [BC], ${lib.drop(2)} }\n- { name: y, providerNames: [BC], ${lib.drop(2)} }"))
        assertTrue("hex" in fails(KnowledgeLoader.SIGNING_BLOCKS, "schemaVersion: 1\nblocks: [{ id: 7109871a, name: v2, kind: signature, source: s, licence: own }]\nv3Attributes: []\nsignatureAlgorithms: []"))
        assertTrue("signature or" in fails(KnowledgeLoader.SIGNING_BLOCKS, "schemaVersion: 1\nblocks: [{ id: 0x1, name: v2, kind: other, source: s, licence: own }]\nv3Attributes: []\nsignatureAlgorithms: []"))
    }

    @Test
    fun `a js marker group must not be empty or hold a blank string`() {
        for (strings in listOf("[[]]", "[[a, b], []]", "[[a, ' ']]")) {
            val entry = "- { library: x, markers: [x], strings: $strings, source: s, licence: own }"
            assertTrue("strings" in fails("js-markers.yaml", entry), strings)
        }
    }

    @Test
    fun `native fingerprints follow A16 - Cronet on file name, ring and sqlcipher-version disabled, Kyber draft marker`() {
        val n = KnowledgeLoader.bundled().nativeFingerprints
        assertEquals("fileName", n.fingerprints.single { it.name == "cronet" }.on)
        assertEquals(listOf("cronet"), n.fingerprints.filter { it.on != "string" }.map { it.name })
        assertEquals(listOf("ring", "sqlcipher-version"), n.fingerprints.filterNot { it.enabled }.map { it.name })
        assertEquals(listOf("X25519Kyber768Draft00"), n.pqcMarkers?.draftStrings)
        val fp = "fingerprints: [{ name: x, regex: \"x\", on: symbol, source: own, licence: own }]\npqcMarkers: null"
        assertTrue("string or fileName" in fails(KnowledgeLoader.NATIVE_FINGERPRINTS, fp))
        val dup = "fingerprints: []\npqcMarkers: { strings: [A], derOidPrefixes: [], draftStrings: [A], source: own, licence: own }"
        assertTrue("duplicate A" in fails(KnowledgeLoader.NATIVE_FINGERPRINTS, dup))
    }

    @Test
    fun `tls-context-names follows M0-10 Table B and checks its ranges`() {
        val t = KnowledgeLoader.bundled().tlsContextNames
        assertEquals(listOf("SSL", "SSLv3", "TLS", "Default", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"), t.names.map { it.name })
        assertEquals(listOf("SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2"), t.find("ssl")?.at(24))
        assertEquals(listOf("TLSv1", "TLSv1.1", "TLSv1.2"), t.find("SSL")?.at(28))
        assertEquals(null, t.find("SSLv3")?.at(26))
        assertEquals(26, t.find("SSLv3")?.absentFrom)
        assertEquals(listOf("TLSv1.2"), t.find("TLSv1")?.at(37))
        assertEquals(null, t.find("TLSv1.3")?.at(28))
        fun names(enables: String, absent: String = "") = "schemaVersion: 1\nnames:\n  - { name: X, enables: [$enables], $absent source: s, licence: own }"
        assertTrue("N-M or N+" in fails(KnowledgeLoader.TLS_CONTEXT_NAMES, names("{ devices: \"24..25\", protocols: [TLSv1] }")))
        assertTrue("ascend" in fails(KnowledgeLoader.TLS_CONTEXT_NAMES, names("{ devices: \"24-30\", protocols: [TLSv1] }, { devices: \"29+\", protocols: [TLSv1] }")))
        assertTrue("only the last" in fails(KnowledgeLoader.TLS_CONTEXT_NAMES, names("{ devices: \"24+\", protocols: [TLSv1] }, { devices: \"30-31\", protocols: [TLSv1] }")))
        assertTrue("protocol" in fails(KnowledgeLoader.TLS_CONTEXT_NAMES, names("{ devices: \"24-25\", protocols: [SSLv2] }")))
        assertTrue("above every range" in fails(KnowledgeLoader.TLS_CONTEXT_NAMES, names("{ devices: \"24-25\", protocols: [TLSv1] }", "absentFrom: 25,")))
    }

    @Test
    fun `rule-exceptions holds the Conscrypt CryptoUpcalls entry for both raw RSA rules and checks its fields`() {
        val all = KnowledgeLoader.bundled().ruleExceptions
        assertEquals(listOf("WEAK-RSA-RAW", "CHECK-RSA-RAW").map { it to "org.conscrypt.CryptoUpcalls" }, all.map { it.rule to it.classPrefix })
        val x = all.first()
        assertTrue(x.covers("org.conscrypt.CryptoUpcalls") && x.covers("org.conscrypt.CryptoUpcalls\$1"))
        assertFalse(x.covers("org.conscrypt.CryptoUpcallsX") || x.covers("org.conscrypt.OpenSSLCipherRSA"))
        assertTrue(x.source.isNotBlank() && x.licence in KnowledgeLoader.LICENCES)
        assertTrue("dotted" in fails(KnowledgeLoader.RULE_EXCEPTIONS, "- { rule: R, classPrefix: \"org/x/Y\", reason: r, source: own, licence: own }"))
        assertTrue("blank" in fails(KnowledgeLoader.RULE_EXCEPTIONS, "- { rule: R, classPrefix: \"org.x.Y\", reason: \" \", source: own, licence: own }"))
        assertTrue("colour" in fails(KnowledgeLoader.RULE_EXCEPTIONS, "- { rule: R, classPrefix: \"org.x.Y\", reason: r, colour: red, source: own, licence: own }"))
    }

    @Test
    fun `SafeYaml rules apply - no anchors`() {
        assertTrue("anchors" in fails(KnowledgeLoader.PROTECTORS, "- &a { name: p, source: own, licence: own }\n- *a"))
    }
}
