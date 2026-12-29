package dev.cbomatic.cli

import dev.cbomatic.engine.runner.ChildArgs
import dev.cbomatic.engine.runner.ChildLauncher
import dev.cbomatic.engine.runner.DefaultChildLauncher
import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipFile
import kotlin.system.exitProcess
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource

private const val DEMO_BANK = "demo-bank-r8-universal.apk"
private const val SDK = "dev.droidcbom.demobank"

/**
 * §3.10, §10 #11: the CBOM of every scan variant is valid against the bundled schemas. The scans of the other `:cli`
 * tests are checked by the same helper ([CbomCheck]); this class adds the variants no other test scans.
 */
class AllCbomsValidTest {
    @TempDir
    lateinit var dir: Path

    /** Complete scans of prebuilt fixtures. */
    enum class Complete(val artefact: String, vararg val options: String) {
        ZOO_JAVA_DEBUG("zoo-java-debug.apk"),
        ZOO_JAVA_R8("zoo-java-r8.apk"),
        ZOO_PACKER("zoo-packer.apk"), // MINIMAL coverage (no golden is MINIMAL since FIX04)
        DEMO_BANK_AAB("demo-bank-r8.aab"),
        SDK_IN_HOST(DEMO_BANK, "--subject-packages", SDK, "--subject-name", "Demo SDK", "--subject-version", "1.2.3"),
        SUBJECT_ONLY(DEMO_BANK, "--subject-packages", SDK, "--subject-only"),
        SUBJECT_ONLY_WITHOUT_MATCH(DEMO_BANK, "--subject-packages", "com.example.absent", "--subject-only"),
    }

    /** Scans that end early: exit 4, `scanComplete=false`. */
    enum class Partial(val launcher: ChildLauncher, vararg val options: String) {
        TRUNCATED_DEX(DefaultChildLauncher),
        ENTRY_LIMIT(DefaultChildLauncher, "--max-entries", "5"),
        CHILD_CRASHED(childMain(CrashingChild::class.java)),
        CHILD_TIMED_OUT(childMain(HangingChild::class.java), "--timeout", "1s"),
    }

    private fun scan(input: Path, launcher: ChildLauncher, options: Array<out String>): Pair<Int, CbomView> {
        val (code, rec) = CliFx.real(dir, "scan", input.toString(), "-o", OUT, "--fail-on-coverage", "none", *options, launcher = launcher)
        val file = CbomCheck.assertAllValid(dir).singleOrNull() ?: error("no CBOM written, exit $code: ${rec.errText}")
        return code to CbomView(file)
    }

    @ParameterizedTest
    @EnumSource(Complete::class)
    fun `complete scan`(variant: Complete) {
        val (code, cbom) = scan(ZooFixtures.bin.resolve(variant.artefact), DefaultChildLauncher, variant.options)
        assertEquals(0, code)
        assertEquals("true", cbom.metadataProperty("scanComplete"))
        // The options must have taken effect, or the variant proves nothing.
        assertEquals(if ("--subject-packages" in variant.options) "library" else "application", cbom.subjectType)
        if (variant == Complete.ZOO_PACKER) assertEquals("MINIMAL", cbom.metadataProperty("coverageLevel"))
        if ("--subject-only" in variant.options) {
            val all = CbomView(Golden.DEMO_BANK.dir.resolve("submission").resolve("cbom.cdx.json")).components.size
            assertTrue(cbom.components.size < all, "${cbom.components.size} of $all components left")
        }
    }

    /** A DEX under `assets/` is outside the ART chain, so the demo bank's algorithms are capabilities here (§5.1.2). */
    @Test
    fun `complete scan with --include-capabilities`() {
        val demoDex = entries(ZooFixtures.bin.resolve(DEMO_BANK)).getValue("classes.dex")
        val (code, cbom) = scan(smallApkWith("assets/plugin.dex", demoDex), DefaultChildLauncher, arrayOf("--include-capabilities"))
        assertEquals(0, code)
        assertTrue(cbom.components.any { cbom.property(it, "usage") == "CAPABILITY" }, "no capability-only asset")
    }

    @ParameterizedTest
    @EnumSource(Partial::class)
    fun `partial scan`(variant: Partial) {
        val input = if (variant == Partial.TRUNCATED_DEX) truncatedDexApk() else CliFx.smallApk
        val (code, cbom) = scan(input, variant.launcher, variant.options)
        assertEquals(4, code)
        assertEquals("false", cbom.metadataProperty("scanComplete"))
        assertEquals((variant != Partial.CHILD_TIMED_OUT).toString(), cbom.metadataProperty("deterministic"))
        // One bad DEX must not lose the assets of the good one.
        if (variant == Partial.TRUNCATED_DEX) assertTrue(cbom.components.any { "cryptoProperties" in it }, "no assets")
    }

    /**
     * [GoldenTest] validates fresh scans of the goldens; this checks the files in the repository (an AAB among them).
     * A MINIMAL CBOM is checked by the complete scan of zoo-packer.apk: since the A.15 change of 23 Dec 2026 no golden
     * is MINIMAL (FIX04).
     */
    @Test
    fun `checked-in goldens, including an AAB`() {
        if (Goldens.updating) return // GoldenTest rewrites them in the same run
        assertEquals(Golden.entries.size, CbomCheck.assertAllValid(Goldens.root).size)
        val levels = Golden.entries.map { CbomView(it.dir.resolve("submission").resolve("cbom.cdx.json")).metadataProperty("coverageLevel") }
        assertEquals(listOf("FULL", "REDUCED", "REDUCED", "REDUCED", "FULL", "FULL"), levels)
    }

    @Test
    fun `the helper fails on an invalid CBOM`() {
        val file = Files.createDirectories(dir.resolve(OUT).resolve("submission")).resolve("cbom.cdx.json")
        Files.writeString(file, "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.7\",\"version\":\"one\"}")
        val e = assertFailsWith<AssertionError> { CbomCheck.assertAllValid(dir) }
        assertTrue(e.message.orEmpty().contains("1 schema error(s)\n  /version: "), e.message)
    }

    /** [CliFx.smallApk] plus one more DEX file that is cut in half. */
    private fun truncatedDexApk(): Path {
        val files = entries(CliFx.smallApk)
        val dex = files.getValue("classes.dex")
        val next = generateSequence(2) { it + 1 }.map { "classes$it.dex" }.first { it !in files }
        return smallApkWith(next, dex.copyOf(dex.size / 2))
    }

    private fun smallApkWith(name: String, bytes: ByteArray): Path {
        val zip = ZipBuilder()
        (entries(CliFx.smallApk) + (name to bytes)).forEach { (n, b) -> zip.add(n, b) }
        return Files.write(dir.resolve("app.apk"), zip.build())
    }

    private fun entries(apk: Path): Map<String, ByteArray> = ZipFile(apk.toFile()).use { zip ->
        zip.entries().toList().associate { it.name to zip.getInputStream(it).use { s -> s.readAllBytes() } }
    }

    private companion object {
        const val OUT = "out"
    }
}

/** Starts [main] instead of the scan's own main class; the test classes are on the child's class path. */
internal fun childMain(main: Class<*>): ChildLauncher = ChildLauncher { argsFile, tempDir ->
    Files.write(argsFile, Files.readAllLines(argsFile).map { if (it == ChildArgs.MAIN_CLASS) main.name else it })
    DefaultChildLauncher.start(argsFile, tempDir)
}

/** A child JVM that dies before it has planned any unit. */
object CrashingChild {
    @JvmStatic
    fun main(args: Array<String>) {
        exitProcess(1)
    }
}

/** A child JVM that never finishes, so `--timeout` always kills it, however fast the machine is. */
object HangingChild {
    @JvmStatic
    fun main(args: Array<String>) {
        Thread.sleep(Long.MAX_VALUE)
    }
}
