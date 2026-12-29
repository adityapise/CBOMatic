package dev.cbomatic.cli

import java.io.ByteArrayInputStream
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.io.TempDir

/**
 * A.17: the release zips hold exactly the designed layout, every library stays its own unchanged jar (no fat JAR), and
 * there is no plug-in folder. The jvm zip is checked in every build; the zip with the bundled runtime needs jlink and is
 * checked in `:cli:distributionTest`.
 */
class DistributionContentsTest {
    @TempDir
    lateinit var dir: Path

    /** Name below the root folder (folders end in `/`) to entry. */
    private fun entries(zip: Path): Map<String, ZipEntry> {
        val root = zip.fileName.toString().removeSuffix(".zip") + "/"
        return ZipFile(zip.toFile()).use { archive ->
            archive.entries().asSequence().toList().associateBy {
                assertTrue(it.name.startsWith(root), "outside the root folder: ${it.name}")
                it.name.removePrefix(root)
            } - ""
        }
    }

    private fun read(zip: Path, name: String): ByteArray = ZipFile(zip.toFile()).use { archive ->
        val entry = archive.getEntry(zip.fileName.toString().removeSuffix(".zip") + "/" + name)
        archive.getInputStream(entry).use { it.readBytes() }
    }

    private fun text(zip: Path, name: String): String = read(zip, name).toString(Charsets.UTF_8)

    private fun checkLayout(zip: Path, launchers: Set<String>, runtime: Boolean) {
        val all = entries(zip)
        val expected = setOf("bin", "lib", "examples", "sbom", "LICENSE", "NOTICE", "THIRD-PARTY-NOTICES.txt", "README.txt")
        assertEquals((if (runtime) expected + "runtime" else expected).sorted(), all.keys.map { it.substringBefore('/') }.distinct().sorted())
        val files = all.keys.filterNot { it.endsWith("/") }
        assertEquals(launchers.map { "bin/$it" }.sorted(), files.filter { it.startsWith("bin/") }.sorted())
        assertEquals(listOf("examples/supplement.example.yaml"), files.filter { it.startsWith("examples/") })
        assertTrue(files.filter { it.startsWith("lib/") }.all { it.matches(Regex("lib/[^/]+\\.jar")) })
        val times = all.values.map { it.timeLocal }.distinct()
        assertEquals(1, times.size, "one fixed timestamp for every entry: $times")
    }

    private fun checkJars(zip: Path) {
        val installed = Files.list(Path.of(System.getProperty("cbomatic.install")).resolve("lib")).use { s -> s.toList() }.associateBy { it.fileName.toString() }
        val jars = entries(zip).keys.filter { it.startsWith("lib/") && it.endsWith(".jar") }.map { it.removePrefix("lib/") }
        assertEquals(installed.keys.sorted(), jars.sorted())
        for (module in listOf("api", "proto", "engine", "analyzers", "outputs", "cli")) {
            assertEquals(1, jars.count { it.matches(Regex("$module(-[0-9].*)?\\.jar")) }, "$module in $jars")
        }
        assertFalse(jars.any { it.startsWith("tools") }, "the :tools module is never shipped")
        assertFalse(jars.any { it.startsWith("r8") }, "D8 is only for library scans, which are off: $jars")
        // A fat JAR would hold our classes next to the libraries' ones and lose the signature files.
        for ((name, file) in installed) {
            val names = ZipInputStream(ByteArrayInputStream(read(zip, "lib/$name"))).use { z -> generateSequence { z.nextEntry }.map { it.name }.toList() }
            assertContentEquals(Files.readAllBytes(file), read(zip, "lib/$name"), name)
            val own = names.any { it.startsWith("dev/cbomatic/") && it.endsWith(".class") }
            val foreign = names.any { it.endsWith(".class") && !it.startsWith("dev/cbomatic/") && !it.startsWith("com/android/") }
            assertFalse(own && foreign, "$name mixes our classes with a library's")
            if (name.startsWith("bc")) assertTrue(names.any { it.matches(Regex("META-INF/BC[^/]*\\.(RSA|DSA|EC)")) }, "$name is not signed")
            if (Regex("(analyzers|outputs)(-[0-9].*)?\\.jar").matches(name)) assertTrue(names.any { it.startsWith("META-INF/services/dev.cbomatic.api.") }, name)
        }
    }

    private fun checkNotices(zip: Path) {
        val notices = text(zip, "THIRD-PARTY-NOTICES.txt")
        for (part in listOf(
            "Community Data License Agreement - Permissive - Version 2.0", "Common CA Database (CCADB)",
            "aapt2 protobuf definitions", "bundletool protobuf definitions", "Apache License",
            "org.bouncycastle:bcprov-jdk18on:", "Copyright 2008 Google Inc.", "Legion of the Bouncy Castle",
        )) {
            assertTrue(notices.contains(part), "THIRD-PARTY-NOTICES.txt misses: $part")
        }
        assertTrue(text(zip, "LICENSE").contains("Version 2.0, January 2004"))
        for (file in listOf("THIRD-PARTY-NOTICES.txt", "README.txt")) assertEquals(emptyList(), LocalTraces.find(OutputTree.of(mapOf(file to read(zip, file)))), file)
    }

    /** §11.5: the tool SBOM is valid for `cbomatic validate` and lists exactly the jars in `lib/`, each with a licence. */
    private fun checkSbom(zip: Path) {
        val name = "cbomatic-${ReleaseZip.version}.sbom.cdx.json"
        assertEquals(listOf("sbom/$name"), entries(zip).keys.filter { it.startsWith("sbom/") && !it.endsWith("/") })
        Files.write(dir.resolve(name), read(zip, "sbom/$name"))
        val (code, rec, _) = CliFx.plan(dir, "validate", name)
        assertEquals(0, code, rec.out.toString() + rec.errText)

        val bom = Json.parseToJsonElement(text(zip, "sbom/$name")).jsonObject
        fun JsonObject.text(key: String): String? = this[key]?.jsonPrimitive?.content
        val metadata = bom.getValue("metadata").jsonObject
        val tool = metadata.getValue("component").jsonObject
        assertEquals(listOf("application", "cbomatic", ReleaseZip.version), listOf("type", "name", "version").map { tool.text(it) })
        // A clock time or a random number would make every build of the zips different.
        assertNull(bom["serialNumber"])
        if (ReleaseZip.version == Goldens.TOOL_VERSION) assertNull(metadata["timestamp"])

        assertNull(tool["externalReferences"], "the git remote of the build machine")

        val components = bom.getValue("components").jsonArray.map { it.jsonObject }
        assertTrue(components.all { !it["licenses"]?.jsonArray.isNullOrEmpty() }, "a component has no licence")
        val (own, libraries) = components.partition { it.text("group") == "dev.cbomatic" }
        assertEquals(listOf("analyzers", "api", "engine", "outputs", "proto"), own.map { it.text("name") })
        assertTrue(own.all { it.text("version") == ReleaseZip.version })
        val ownJar = Regex("lib/(api|proto|engine|analyzers|outputs|cli)(-[0-9].*)?\\.jar")
        val jars = entries(zip).keys.filter { it.startsWith("lib/") && it.endsWith(".jar") && !ownJar.matches(it) }
        val listed = libraries.map { library ->
            library.getValue("hashes").jsonArray.map { it.jsonObject }.single { it.text("alg") == "SHA-256" }.text("content").orEmpty()
        }
        val sha256 = MessageDigest.getInstance("SHA-256")
        assertEquals(jars.map { HexFormat.of().formatHex(sha256.digest(read(zip, it))) }.sorted(), listed.sorted())

        val refs = (components + tool).map { it.text("bom-ref") }.toSet()
        val graph = bom.getValue("dependencies").jsonArray.map { it.jsonObject }
        assertEquals(refs, graph.map { it.text("ref") }.toSet())
        assertTrue(graph.flatMap { it.getValue("dependsOn").jsonArray }.all { it.jsonPrimitive.content in refs })
    }

    @Test
    fun `the jvm zip has the designed files, both launchers and no runtime`() {
        val zip = ReleaseZip.jvm
        assertEquals("cbomatic-${ReleaseZip.version}-jvm.zip", zip.fileName.toString())
        checkLayout(zip, launchers = setOf("cbomatic", "cbomatic.bat"), runtime = false)
        checkJars(zip)
        checkNotices(zip)
        checkSbom(zip)
        val source = CliFx.repoRoot.resolve("cli").resolve("src").resolve("dist").resolve("bin")
        for (launcher in listOf("cbomatic", "cbomatic.bat")) assertContentEquals(Files.readAllBytes(source.resolve(launcher)), read(zip, "bin/$launcher"))
        assertFalse(text(zip, "bin/cbomatic").contains('\r'), "a carriage return breaks the shell script")
        assertFalse(text(zip, "bin/cbomatic.bat").contains(Regex("(?<!\r)\n")), "the batch file needs Windows line endings")
        assertEquals(0b111_101_101, unixMode(zip, "bin/cbomatic"))
    }

    @Test
    @Tag("distribution")
    fun `the OS zip has the designed files, one launcher and the linked runtime`() {
        val zip = ReleaseZip.os
        val windows = InstalledCli.WINDOWS
        assertEquals("cbomatic-${ReleaseZip.version}-${if (windows) "windows" else "linux"}-x64.zip", zip.fileName.toString())
        checkLayout(zip, launchers = setOf(if (windows) "cbomatic.bat" else "cbomatic"), runtime = true)
        checkJars(zip)
        checkNotices(zip)
        checkSbom(zip)
        val java = if (windows) "runtime/bin/java.exe" else "runtime/bin/java"
        assertEquals(0b111_101_101, unixMode(zip, java))
        if (!windows) assertEquals(0b111_101_101, unixMode(zip, "runtime/lib/jspawnhelper"))
        assertTrue(entries(zip).keys.any { it.startsWith("runtime/legal/java.base/") }, "the runtime's licence files")
        val modules = Files.readAllLines(CliFx.repoRoot.resolve("release").resolve("jlink-modules.txt"))
            .map { it.substringBefore('#').trim() }.filter { it.isNotEmpty() }
        val release = text(zip, "runtime/release")
        assertTrue(release.contains("JAVA_VERSION=\"25"), release)
        assertTrue(modules.all { Regex("[\" ]${Regex.escape(it)}[\" ]").containsMatchIn(release) }, release)
    }

    /** Permission bits of [name] in the central directory (external attributes, upper 16 bits), which `java.util.zip` hides. */
    private fun unixMode(zip: Path, name: String): Int {
        val bytes = Files.readAllBytes(zip)
        fun u16(at: Int): Int = (bytes[at].toInt() and 0xff) or ((bytes[at + 1].toInt() and 0xff) shl 8)
        fun u32(at: Int): Int = u16(at) or (u16(at + 2) shl 16)
        val end = (bytes.size - 22 downTo 0).first { u32(it) == 0x06054b50 }
        val wanted = zip.fileName.toString().removeSuffix(".zip") + "/" + name
        var at = u32(end + 16)
        repeat(u16(end + 10)) {
            val nameLength = u16(at + 28)
            if (String(bytes, at + 46, nameLength, Charsets.UTF_8) == wanted) return (u32(at + 38) ushr 16) and 0b111_111_111
            at += 46 + nameLength + u16(at + 30) + u16(at + 32)
        }
        throw AssertionError("$wanted is not in ${zip.fileName}")
    }
}
