package dev.cbomatic.cli.zoo

import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.cli.ZooFixtures
import dev.cbomatic.fixtures.SigningBlockBuilder
import java.nio.file.Files
import java.util.zip.ZipFile
import kotlin.math.ln
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import org.junit.jupiter.params.provider.ValueSource

/**
 * The protected and media fixtures (§10 #4) and the known false positives (§10 #5) against real scans. [ZooTest] checks
 * the same files, but it is not part of `test`; these checks are.
 */
class ProtectedZooTest {
    /** [signals] are all signals that lower the level. */
    enum class Fixture(val artefact: String, val level: CoverageLevel, val signals: Set<String>) {
        STRENC("zoo-strenc-r8.apk", CoverageLevel.REDUCED, setOf("OBF-STRINGS")),
        PACKER("zoo-packer.apk", CoverageLevel.MINIMAL, setOf("MANIFEST-CLASSES-MISSING", "CODE-SHARE", "PROTECTOR-GENERIC", "DYNAMIC-LOAD")),
        MEDIA("zoo-media.apk", CoverageLevel.FULL, setOf()),
        FLUTTER("zoo-flutter.apk", CoverageLevel.MINIMAL, setOf("FRAMEWORK-FLUTTER", "CODE-SHARE", "OBF-REFLECTION")),
    }

    @ParameterizedTest
    @EnumSource(Fixture::class)
    fun `each fixture has its level for the intended reasons and matches its expected yaml`(f: Fixture) {
        val (expected, scan) = scan(f.artefact)
        assertEquals(f.level, expected.coverage, "${f.artefact}: expected.yaml")
        assertEquals(emptyList(), check(expected, scan).failures)
        assertEquals(f.signals, scan.inventory.coverage.signals.filter { it.affects != null }.map { it.code }.toSet())
        if (f == Fixture.PACKER) {
            assertEquals(
                "the app can load more code while it runs; such code may be missing from this list. Ask the vendor what is loaded. " +
                    "Found: InMemoryDexClassLoader in classes.dex: zoo.stub.StubFactory.instantiateClassLoader",
                scan.inventory.coverage.signals.single { it.code == "DYNAMIC-LOAD" }.detail,
            )
        }
    }

    /** FULL means something only if the files look encrypted and nothing but their magic tells them apart (A.15). */
    @Test
    fun `the media files are 20 MiB, high-entropy, and not even noted`() {
        val sizes = ZipFile(ZooFixtures.bin.resolve(Fixture.MEDIA.artefact).toFile()).use { z ->
            z.entries().asSequence().filter { it.name.startsWith("assets/media/") }.map { e ->
                val bytes = z.getInputStream(e).use { it.readNBytes(WINDOW) }
                assertTrue(e.size > MIN_SIZE && entropy(bytes) >= MIN_BITS, "${e.name}: ${e.size} bytes, ${entropy(bytes)} bits per byte")
                e.size
            }.toList()
        }
        assertEquals(20L * 1024 * 1024, sizes.sum())
        assertEquals(setOf("CODE-SHARE"), scan(Fixture.MEDIA.artefact).second.inventory.coverage.signals.map { it.code }.toSet())
    }

    /** The scan of zoo-media has no unknown block (its expected.yaml); here: the two known ones are really in the file. */
    @Test
    fun `zoo-media carries verity padding and dependency info`() {
        val apk = Files.readAllBytes(ZooFixtures.bin.resolve(Fixture.MEDIA.artefact))
        val end = lastIndexOf(apk, SigningBlockBuilder.MAGIC, apk.size)
        assertTrue(end > 0, "no signing block")
        val start = end - BLOCK_SEARCH
        for (id in listOf(SigningBlockBuilder.VERITY_PADDING, SigningBlockBuilder.DEPENDENCY_INFO)) {
            assertTrue(lastIndexOf(apk, SigningBlockBuilder.u32(id), end) > start, "no block 0x${id.toUInt().toString(16)}")
        }
    }

    /** §10 #5: delegating trust manager, MD5 cache key in an allowlisted package, `SSLContext.getInstance("TLS")`. */
    @ParameterizedTest
    @ValueSource(strings = ["zoo-java-debug.apk", "zoo-kotlin-debug.apk"])
    fun `the known false positives of the zoo stay away`(artefact: String) {
        val (expected, scan) = scan(artefact)
        val rows = check(expected, scan).rows
        fun one(case: String, field: String) = rows.single { it.case.drop(2) == case && it.field == field }
        val checks = listOf(
            one("046", "absent:FIND-TRUST-ALL#absent"),
            one("024", "ALGORITHM:MD5#rules"),
            one("024", "ALGORITHM:MD5#ruleSeverity.LEGACY-MD5-OTHER"),
            one("055", "absent:WEAK-TLS-LT12#absent"),
        )
        assertEquals(emptyList(), checks.filterNot { it.ok })
        assertEquals("INFO", checks[2].actual)
        assertEquals(emptyList(), scan.unknownSigningBlocks)
    }

    private fun scan(artefact: String): Pair<ExpectedFile, ZooScan> =
        ExpectedYaml.load(ZooFixtures.expected.resolve("$artefact.expected.yaml")) to ZooScanner.scan(ZooFixtures.bin.resolve(artefact), ZooTest.AS_OF)

    private fun check(expected: ExpectedFile, scan: ZooScan): CheckResult =
        ZooChecker(expected, scan.inventory, "debug" in expected.artefact, scan.unknownSigningBlocks).check()

    private fun lastIndexOf(b: ByteArray, what: ByteArray, before: Int): Int =
        (before - what.size downTo 0).firstOrNull { at -> what.indices.all { b[at + it] == what[it] } } ?: -1

    private fun entropy(b: ByteArray): Double =
        b.groupBy { it }.values.sumOf { val p = it.size.toDouble() / b.size; -p * ln(p) } / ln(2.0)

    private companion object {
        /** `HIGH-ENTROPY-ASSET` of A.15. */
        const val WINDOW = 1024 * 1024
        const val MIN_SIZE = 64L * 1024
        const val MIN_BITS = 7.9

        /** Both blocks lie within the last bytes before the magic: signing blocks are a few kilobytes. */
        const val BLOCK_SEARCH = 16 * 1024
    }
}
