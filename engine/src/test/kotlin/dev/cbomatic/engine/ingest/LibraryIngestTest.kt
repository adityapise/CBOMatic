package dev.cbomatic.engine.ingest

import dev.cbomatic.api.Limits
import dev.cbomatic.engine.ingest.IngestTestSupport.limits
import dev.cbomatic.engine.ingest.IngestTestSupport.objectLimits
import dev.cbomatic.engine.ingest.IngestTestSupport.write
import dev.cbomatic.fixtures.ZipBuilder
import dev.cbomatic.fixtures.ZipBuilder.Companion.STORED
import java.nio.file.Path
import java.util.jar.JarFile
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

class LibraryIngestTest {
    @TempDir
    lateinit var dir: Path

    private val klass = byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xBA.toByte(), 0xBE.toByte(), 0, 0, 0, 61)

    private fun jar(vararg names: String) = ZipBuilder().apply { names.forEach { add(it, klass) } }

    private fun aar(classes: ByteArray = jar("a/A.class").build()) =
        ZipBuilder().add("AndroidManifest.xml", "<manifest/>".toByteArray()).add("classes.jar", classes)

    private fun open(z: ZipBuilder, limits: Limits = limits(), name: String = "lib.aar") =
        LibraryIngest.open(write(dir, z, name), limits, objectLimits, dir.resolve("spill"))

    private fun refused(z: ZipBuilder, detail: String, limits: Limits = limits()) {
        val e = assertFailsWith<IngestException> { open(z, limits).close() }
        assertEquals("CBM-E002" to detail, e.code to e.detail, e.message)
        assertFalse(e.message!!.contains("android", ignoreCase = true), e.message)
    }

    private fun LibraryIngest.Opened.details() = signals.map { it.detail }

    private fun LibraryIngest.Opened.names() = classes.map { it.display }

    @Test
    fun `AAR - classes of the top level, classes_jar and libs, without module-info and versions`() {
        val inner = jar("a/A.class", "module-info.class", "META-INF/versions/11/a/A.class").add("a/x.properties", ByteArray(3))
        val z = aar(inner.build()).add("libs/z.jar", jar("z/Z.class").build()).add("libs/b.jar", jar("b/B.class", "module-info.class").build())
        open(z).use { o ->
            assertEquals(LibraryType.AAR, o.type)
            assertEquals(listOf("", "classes.jar", "libs/b.jar", "libs/z.jar"), o.containers.map { it.id })
            assertEquals(listOf("classes.jar!/a/A.class", "libs/b.jar!/b/B.class", "libs/z.jar!/z/Z.class"), o.names())
            assertEquals(3, o.skippedClasses)
            assertEquals(emptyList(), o.signals)
        }
    }

    @Test
    fun `JAR - top level only, nested jars are a signal`() {
        val z = jar("a/A.class").add("assets/p.jar", jar("p/P.class").build()).add("libs/q.jar", jar("q/Q.class").build())
        open(z, name = "lib.jar").use { o ->
            assertEquals(LibraryType.JAR, o.type)
            assertEquals(listOf("a/A.class"), o.names())
            val s = o.signals.single()
            assertEquals("LIB-NESTED-JAR", s.code)
            assertEquals(listOf("assets/p.jar", "libs/q.jar"), s.entries)
        }
    }

    @Test
    fun `a bomb as classes_jar is stopped by the ratio limit`() =
        refused(ZipBuilder().add("AndroidManifest.xml", "<manifest/>".toByteArray()).addZeros("classes.jar", 32), "LIMIT-RATIO")

    @Test
    fun `a bomb as one of the libs leaves a partial result with a diagnostic`() {
        open(aar().addZeros("libs/bomb.jar", 32)).use { o ->
            assertEquals(listOf("classes.jar!/a/A.class"), o.names())
            assertEquals(listOf("LIMIT-RATIO"), o.diagnostics.map { it.code })
            assertEquals(listOf("libs/bomb.jar"), o.signals.single().entries)
        }
    }

    @Test
    fun `300001 entries spread over jars hit the entry limit`() {
        fun part(name: String, n: Int) = jar(name).fillTo(n).build()
        val z = aar(part("a/A.class", 100_000)).add("libs/b.jar", part("b/B.class", 100_000)).add("libs/c.jar", part("c/C.class", 100_001))
        open(z).use { o ->
            assertEquals(listOf("classes.jar!/a/A.class", "libs/b.jar!/b/B.class"), o.names())
            assertEquals(listOf(IngestCodes.LIMIT_ENTRIES), o.diagnostics.map { it.code })
        }
    }

    @Test
    fun `nesting depth - max-depth 1 keeps classes_jar closed, and a jar inside it is never opened`() {
        refused(aar(), "LIMIT-DEPTH", limits("max-depth" to "1"))
        open(aar(jar("a/A.class").add("in.jar", jar("i/I.class").build()).build())).use { o ->
            assertEquals(listOf("classes.jar!/a/A.class"), o.names())
            assertEquals(listOf("classes.jar!/in.jar"), o.signals.single().entries)
        }
    }

    @Test
    fun `a truncated jar, a jar that is not a zip and a non-zip input are refused`() {
        val good = jar("a/A.class").build()
        refused(aar(good.copyOf(good.size / 2)), "ZIP-NO-EOCD")
        refused(aar("not a zip, only some text here".toByteArray()), "ZIP-NO-EOCD")
        refused(aar(ByteArray(0)), "ZIP-NO-EOCD")
        val e = assertFailsWith<IngestException> {
            LibraryIngest.open(write(dir, good.copyOf(good.size - 4), "cut.jar"), limits(), objectLimits, dir).close()
        }
        assertEquals("CBM-E002", e.code)
    }

    @Test
    fun `an encrypted classes_jar, lib jar or class is refused`() {
        val secret: ZipBuilder.Entry.() -> Unit = { flags = flags or ZipBuilder.ENCRYPTED_FLAG }
        val manifest = ZipBuilder().add("AndroidManifest.xml", "<manifest/>".toByteArray())
        refused(manifest.add("classes.jar", jar("a/A.class").build(), configure = secret), "ZIP-ENCRYPTED-ENTRY")
        refused(aar().add("libs/a.jar", ByteArray(8), configure = secret), "ZIP-ENCRYPTED-ENTRY")
        refused(jar("a/A.class").add("b/B.class", klass, configure = secret), "ZIP-ENCRYPTED-ENTRY")
    }

    @Test
    fun `dot-dot names are an anomaly and never become paths`() {
        open(aar(jar("../../evil/E.class").build()).add("libs/..", ByteArray(1))).use { o ->
            assertEquals(listOf("classes.jar!/../../evil/E.class"), o.names())
            assertTrue("ZIP-NAME-DOTDOT" in o.details(), o.details().toString())
        }
    }

    @Test
    fun `the same class in two jars is refused`() =
        refused(aar(jar("a/A.class").build()).add("libs/a.jar", jar("a/A.class").build()), "LIB-DUPLICATE-CLASS")

    @Test
    fun `duplicate entry names - a class or an opened jar is refused, others are a signal`() {
        refused(jar("a/A.class", "a/A.class"), "ZIP-DUPLICATE")
        refused(aar().add("classes.jar", jar("b/B.class").build()), "ZIP-DUPLICATE")
        open(jar("a/A.class").add("r.txt", ByteArray(1)).add("r.txt", ByteArray(2))).use { o ->
            val s = o.signals.single()
            assertEquals(IngestCodes.ANOMALOUS to "ZIP-DUPLICATE", s.code to s.detail)
        }
    }

    @Test
    fun `a broken structure is refused, a preamble is a signal`() {
        refused(jar("a/A.class").add("b/B.class", klass) { localName = "b/C.class".toByteArray() }, "ZIP-NAME-MISMATCH")
        refused(jar("a/A.class").add("b/B.class", klass) { localCrc = 1 }, "ZIP-LOCAL-MISMATCH")
        // An opened jar is read in full, so its CRC is checked here; a class is checked when its reader reads it.
        refused(aar().add("libs/a.jar", jar("b/B.class").build()) { cdCrc = 1; localCrc = 1 }, "ZIP-CRC-MISMATCH")
        refused(jar("a/A.class").addRawName(byteArrayOf(-1, -2), klass), "ZIP-NAME-ENCODING")
        refused(jar("a/A.class").apply { trailing = ByteArray(3) }, "ZIP-TRAILING-BYTES")
        open(jar("a/A.class").apply { preamble = ByteArray(4) }).use { assertEquals(listOf("ZIP-PREAMBLE"), it.details()) }
    }

    @Test
    fun `a zero-length class and a wrong magic are signals and are not listed`() {
        val z = jar("a/A.class").add("b/Empty.class", ByteArray(0)).add("c/Text.class", "hello".toByteArray(), STORED)
        open(z).use { o ->
            assertEquals(listOf("a/A.class"), o.names())
            val s = o.signals.single()
            assertEquals("LIB-NOT-A-CLASS", s.detail)
            assertEquals(listOf("b/Empty.class", "c/Text.class"), s.entries)
        }
        refused(ZipBuilder().add("b/Empty.class", ByteArray(0)), "LIB-NO-CLASSES")
    }

    private fun javaSees(bytes: ByteArray, name: String) = JarFile(write(dir, bytes, "java.jar").toFile()).use { j ->
        assertTrue(j.getEntry(name) != null && j.getInputStream(j.getEntry(name)).use { it.readBytes() }.isNotEmpty(), "Java sees $name")
    }

    private fun hidden(bytes: ByteArray, detail: String) {
        javaSees(bytes, HiddenClassJars.HIDDEN)
        refused(aar(jar("z/Z.class").build()).add("libs/h.jar", bytes), detail)
        refused(aar(bytes), detail)
    }

    @Test
    fun `an entry count below the directory hides a class from us, so it is refused`() = hidden(HiddenClassJars.lowCount(), "ZIP-CD-COUNT")

    @Test
    fun `a second directory in the gap before the EOCD is refused`() = hidden(HiddenClassJars.gap(), "ZIP-CD-GAP")

    @Test
    fun `an EOCD followed by bytes can differ from Java's, so it is refused`() = hidden(HiddenClassJars.trailing(), "ZIP-TRAILING-BYTES")

    @Test
    fun `a ZIP64 record that disagrees with the classic EOCD is refused`() = hidden(HiddenClassJars.zip64(), "ZIP-ZIP64-CONFLICT")

    @Test
    fun `a full ZIP64 extra field that Java reads in another order is refused`() {
        val bytes = HiddenClassJars.fullExtra()
        JarFile(write(dir, bytes, "java.jar").toFile()).use { j ->
            assertTrue("HIDDEN" in String(j.getInputStream(j.getEntry("a/A.class")).use { it.readBytes() }))
        }
        refused(aar(jar("z/Z.class").build()).add("libs/h.jar", bytes), "ZIP-ZIP64-CONFLICT")
        refused(aar(bytes), "ZIP-ZIP64-CONFLICT")
    }

    @Test
    fun `a valid ZIP64 jar opens`() {
        val bytes = jar().add("a/A.class", klass) { zip64 = true }.apply { zip64Eocd = true }.build()
        javaSees(bytes, "a/A.class")
        open(aar(bytes)).use {
            assertEquals(listOf("classes.jar!/a/A.class"), it.names())
            assertEquals(emptyList(), it.signals)
        }
    }

    @Test
    fun `classes_jar over a limit refuses the AAR even when a lib jar is fine`() {
        val z = ZipBuilder().add("AndroidManifest.xml", "<manifest/>".toByteArray()).addZeros("classes.jar", 32)
        refused(z.add("libs/a.jar", jar("a/A.class").build()), "LIMIT-RATIO")
        val many = aar(jar("a/A.class").fillTo(20).build()).add("libs/b.jar", jar("b/B.class").build())
        refused(many, IngestCodes.LIMIT_ENTRIES, limits("max-entries" to "10"))
    }

    @Test
    fun `lint and api jars are not signals, and jar is matched in any case`() {
        val z = aar().add("lint.jar", jar("l/L.class").build()).add("api.jar", jar("p/P.class").build()).add("libs/X.JAR", jar("x/X.class").build())
        open(z).use { o ->
            assertEquals(listOf("classes.jar!/a/A.class", "libs/X.JAR!/x/X.class"), o.names())
            assertEquals(emptyList(), o.signals)
        }
        open(jar("a/A.class").add("assets/P.Jar", jar("p/P.class").build())).use { assertEquals(listOf("assets/P.Jar"), it.signals.single().entries) }
    }

    @Test
    fun `the message says what is wrong`() {
        fun message(z: ZipBuilder) = assertFailsWith<IngestException> { open(z).close() }.message!!
        assertTrue("no class files" in message(ZipBuilder().add("jni/x86/a.so", ByteArray(4))))
        assertTrue("server application" in message(jar("WEB-INF/classes/a/A.class")))
        assertTrue("over a scan limit" in message(ZipBuilder().add("AndroidManifest.xml", ByteArray(0)).addZeros("classes.jar", 32)))
        assertTrue("cannot be read safely" in message(jar("a/A.class", "a/A.class")))
    }

    @Test
    fun `AAR without classes_jar and server archives have their own codes`() {
        refused(ZipBuilder().add("AndroidManifest.xml", "<manifest/>".toByteArray()).add("libs/a.jar", jar("a/A.class").build()), "LIB-AAR-NO-CLASSES-JAR")
        refused(jar("WEB-INF/classes/a/A.class"), "LIB-WEB-ARCHIVE")
        refused(jar("org/L.class").add("BOOT-INF/classes/a/A.class", klass), "LIB-BOOT-ARCHIVE")
    }
}
