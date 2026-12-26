package dev.cbomatic.engine.ingest

import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.SplitPieceIdentity
import dev.cbomatic.api.SplitPieceInspector
import dev.cbomatic.engine.ingest.IngestTestSupport.limits
import dev.cbomatic.engine.ingest.IngestTestSupport.objectLimits
import dev.cbomatic.engine.ingest.IngestTestSupport.write
import dev.cbomatic.engine.runner.UsageException
import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** §4.6 installed split set: folder and file resolution, the identity checks, required split types (FIX05). */
class SplitSetIngestTest {
    @TempDir
    lateinit var dir: Path

    private val base = SplitPieceIdentity("com.example.bank", 42, null, listOf("base__abi", "base__density"), emptyList(), true, listOf("aa"))
    private val abi = base.copy(split = "config.arm64_v8a", requiredSplitTypes = emptyList(), splitTypes = listOf("base__abi"), playSplitsRequired = false)
    private val density = abi.copy(split = "config.xxhdpi", splitTypes = listOf("base__density"))

    /** Identities by piece file name: the engine reads no manifest itself. */
    private fun inspector(ids: Map<String, SplitPieceIdentity?>) = SplitPieceInspector { view, _ -> ids[view.fileName] }

    private fun piece(name: String, d: Path = dir): Path = write(d, ZipBuilder.minimalApk(), name)

    private fun set(vararg names: String): SplitSetInput = SplitSetInput(names.map { piece(it) }.sortedBy { it.fileName.toString() }, names.first())

    private fun open(s: SplitSetInput, ids: Map<String, SplitPieceIdentity?>) = Ingest.openSet(s, limits(), objectLimits, false, inspector(ids))

    private val full = mapOf("base.apk" to base, "split_config.arm64_v8a.apk" to abi, "split_config.xxhdpi.apk" to density)

    @Test
    fun `a complete set - every piece is a container, the top level shows nothing, no warning`() {
        open(set("base.apk", "split_config.arm64_v8a.apk", "split_config.xxhdpi.apk"), full).use { o ->
            assertEquals(InputKind.SPLIT_SET, o.result.kind)
            assertEquals(listOf("", "base.apk", "split_config.arm64_v8a.apk", "split_config.xxhdpi.apk"), o.result.containers)
            assertEquals(emptyList(), o.result.warnings)
            assertEquals(emptyList(), o.result.signals)
            val v = ZipArtifactView(InputKind.SPLIT_SET, "base.apk", "00", o.containers, o.result.skippedEntries)
            assertTrue(v.entries().none { it.container.isEmpty() }, "the set's own container holds no entries")
            assertNull(v.rawSize(""))
            assertEquals(Files.size(dir.resolve("base.apk")), v.rawSize("base.apk"))
            assertTrue(v.entries().any { it.display == "split_config.arm64_v8a.apk!/AndroidManifest.xml" })
        }
    }

    @Test
    fun `a missing required split type gives CBM-W007 and SPLITS-MISSING`() {
        open(set("base.apk", "split_config.xxhdpi.apk"), full).use { o ->
            assertEquals(1, o.result.warnings.size)
            assertTrue(o.result.warnings.single().startsWith("CBM-W007 - parts of the split app are missing from the .apks set or split set: split types base__abi."))
            val s = o.result.signals.single()
            assertEquals(listOf("SPLITS-MISSING", CoverageLevel.REDUCED, listOf("base__abi")), listOf(s.code, s.affects, s.entries))
        }
    }

    @Test
    fun `a base that only has the Play meta-data and no split given is incomplete too`() {
        val ids = mapOf("base.apk" to base.copy(requiredSplitTypes = emptyList()))
        open(set("base.apk"), ids).use { o ->
            assertTrue("the base APK requires split APKs and none was given" in o.result.warnings.single())
            assertEquals(listOf("base.apk"), o.result.signals.single().entries)
        }
    }

    @Test
    fun `mixed packages, versions, signers or bases are CBM-E016`() {
        val cases = listOf(
            Ingest.PACKAGE_MISMATCH to mapOf("base.apk" to base, "split_a.apk" to abi.copy(packageName = "com.other")),
            Ingest.VERSION_MISMATCH to mapOf("base.apk" to base, "split_a.apk" to abi.copy(versionCode = 43)),
            Ingest.SIGNER_MISMATCH to mapOf("base.apk" to base, "split_a.apk" to abi.copy(signerCertSha256 = listOf("bb"))),
            Ingest.TWO_BASES to mapOf("base.apk" to base, "split_a.apk" to base),
            SplitSetInput.NO_BASE to mapOf("base.apk" to abi, "split_a.apk" to density),
        )
        for ((detail, ids) in cases) {
            val e = assertFailsWith<IngestException>(detail) { open(set("base.apk", "split_a.apk"), ids).close() }
            assertEquals(IngestCodes.SPLIT_SET to detail, e.code to e.detail)
        }
    }

    @Test
    fun `a piece that is not an APK is CBM-E016`() {
        val aab = write(dir, ZipBuilder().add("BundleConfig.pb", byteArrayOf(1)).add("base/manifest/AndroidManifest.xml", byteArrayOf(1)), "split_x.apk")
        val s = SplitSetInput(listOf(piece("base.apk"), aab), "base.apk")
        val e = assertFailsWith<IngestException> { open(s, full).close() }
        assertEquals(IngestCodes.SPLIT_SET to Ingest.NOT_APK, e.code to e.detail)
    }

    @Test
    fun `every piece shares one inflation total and all archives are closed on an error`() {
        val opened = AtomicInteger()
        val counting = SplitPieceInspector { view, _ -> opened.incrementAndGet().let { full[view.fileName] } }
        val s = set("base.apk", "split_config.arm64_v8a.apk")
        Ingest.openSet(s, limits(), objectLimits, false, counting).use { o ->
            assertTrue(o.archive.inflationCounter === o.containers.last().archive.inflationCounter)
        }
        assertEquals(2, opened.get())
        assertFailsWith<IngestException> { Ingest.openSet(s, limits(), objectLimits, false) { _, _ -> null }.close() }
        // Windows keeps a file open by a leaked channel from being deleted.
        s.pieces.forEach { Files.delete(it) }
    }

    @Test
    fun `a folder - base_apk and split files are pieces, other files are ignored with a note`() {
        val folder = Files.createDirectories(dir.resolve("installed"))
        listOf("base.apk", "split_config.arm64_v8a.apk", "split_config.xxhdpi.apk").forEach { piece(it, folder) }
        Files.writeString(folder.resolve("notes.txt"), "x")
        piece("other.apk", folder)
        Files.createDirectories(folder.resolve("sub"))
        val s = checkNotNull(SplitSetInput.resolve(listOf(folder)))
        assertEquals(listOf("base.apk", "split_config.arm64_v8a.apk", "split_config.xxhdpi.apk"), s.pieceNames)
        assertEquals("installed", s.displayName)
        assertEquals(listOf("notes.txt", "other.apk"), s.ignored)
        open(s, full).use { o ->
            val note = o.result.signals.single()
            assertEquals(listOf(Ingest.IGNORED, null, listOf("notes.txt", "other.apk")), listOf(note.code, note.affects, note.entries))
            assertEquals("${Ingest.IGNORED_NOTE}: notes.txt, other.apk", note.detail)
        }
        assertTrue(Ingest.ignoredNote((1..12).map { "f$it" }).endsWith("f9, f10 and 2 more"))
    }

    @Test
    fun `resolution - one file is no split set, a folder without base_apk and duplicate names are errors`() {
        assertNull(SplitSetInput.resolve(listOf(piece("app.apk"))))
        assertNull(SplitSetInput.resolve(listOf(dir.resolve("missing.apk"))), "a missing single file is reported later as CBM-E007")
        val empty = Files.createDirectories(dir.resolve("empty"))
        piece("split_a.apk", empty)
        assertEquals("CBM-E016", assertFailsWith<UsageException> { SplitSetInput.resolve(listOf(empty)) }.code)
        val other = Files.createDirectories(dir.resolve("other"))
        val twice = listOf(piece("base.apk"), piece("base.apk", other))
        assertEquals("CBM-E016", assertFailsWith<UsageException> { SplitSetInput.resolve(twice) }.code)
        assertEquals("CBM-E007", assertFailsWith<UsageException> { SplitSetInput.resolve(listOf(piece("base.apk"), dir.resolve("gone.apk"))) }.code)
        val files = checkNotNull(SplitSetInput.resolve(listOf(piece("split_b.apk"), piece("base.apk"))))
        assertEquals("split_b.apk" to listOf("base.apk", "split_b.apk"), files.displayName to files.pieceNames)
    }

    @Test
    fun `the set hash does not depend on argument order and changes with any piece`() {
        val a = SplitSetInput.setSha256(sortedMapOf("base.apk" to "11", "split_a.apk" to "22"))
        assertEquals(a, SplitSetInput.setSha256(sortedMapOf("split_a.apk" to "22", "base.apk" to "11")))
        assertTrue(a != SplitSetInput.setSha256(sortedMapOf("base.apk" to "11", "split_a.apk" to "23")))
        assertEquals(64, a.length)
    }
}
