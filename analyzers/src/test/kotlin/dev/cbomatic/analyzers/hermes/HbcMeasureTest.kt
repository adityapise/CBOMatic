package dev.cbomatic.analyzers.hermes

import org.junit.jupiter.api.Assumptions.assumeTrue
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.readBytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The counters of board item H09 count what the limits count: each limit set to the counter passes, one below does not. */
class HbcMeasureTest {
    private val file = HbcFile.read(Path.of("src/test/resources/js-libraries/own/96-library.hbc").readBytes())

    private fun errors(dataflow: HbcDataflow): Set<HbcFlowError> {
        val errors = HashSet<HbcFlowError>()
        dataflow.read { facts -> facts.error?.let(errors::add) }
        return errors
    }

    @Test
    fun `the steps of the dataflow`() {
        val measured = HbcDataflow(file)
        assertEquals(emptySet(), errors(measured))
        val function = measured.highestFunctionSteps
        val all = measured.usedFileSteps
        assertTrue(function in 1..all)
        assertEquals(emptySet(), errors(HbcDataflow(file, functionSteps = function)))
        assertEquals(setOf(HbcFlowError.FUNCTION_LIMIT), errors(HbcDataflow(file, functionSteps = function - 1)))
        assertEquals(emptySet(), errors(HbcDataflow(file, fileSteps = all)))
        assertEquals(setOf(HbcFlowError.FILE_LIMIT), errors(HbcDataflow(file, fileSteps = all - 1)))
    }

    @Test
    fun `the steps of the modules`() {
        val steps = HbcModules.read(file).moduleSteps
        assertTrue(steps > 0)
        assertEquals(null, HbcModules.read(file, steps = steps).error)
        assertEquals(HbcOriginReason.LIMIT, HbcModules.read(file, steps = steps - 1).error)
    }

    @Test
    fun `the steps of the questions`() {
        val modules = HbcModules.read(file)
        // The three modules of the library that require nothing or what is among them, as a list of known files.
        val known = (0..2).map { id ->
            HbcLibraryFile("crypto-js/$id.js", listOf("m$id"), false, modules.dependencies(id)!!.map { "crypto-js/$it.js" }, mapOf(96 to modules.codePrint(id)!!))
        }
        fun overLimit(of: HbcModules) = HbcLibraries(file, of, known).isOverLimit
        assertFalse(overLimit(modules))
        val steps = modules.usedQuestionSteps
        assertTrue(steps > 0)
        // The limit wants one step left.
        assertFalse(overLimit(HbcModules.read(file, questionSteps = steps + 1)))
        assertTrue(overLimit(HbcModules.read(file, questionSteps = steps)))
    }

    @Test
    fun `the held budget`() {
        val held = HbcModules.read(file).usedHeldBudget
        assertTrue(held > 0)
        assertFalse(HbcModules.readHolding(file, HbcDataflow(file), held, null).isHeldLost)
        assertTrue(HbcModules.readHolding(file, HbcDataflow(file), held - 1, null).isHeldLost)
    }

    /** The lines that `js-libraries/measure.py` reads. */
    @Test
    fun `main prints numbers only, once with each held budget`() {
        val bytes = ByteArrayOutputStream()
        val console = System.out
        System.setOut(PrintStream(bytes, true, Charsets.UTF_8))
        try {
            HbcMeasure.main(arrayOf("src/test/resources/js-libraries/own/96-library.hbc"))
        } finally {
            System.setOut(console)
        }
        val lines = bytes.toString(Charsets.UTF_8).trim().lines()
        assertEquals(listOf("times=1", "times=4"), lines.map { it.split(' ')[2] })
        val line = Regex("HbcMeasure 96-library\\.hbc times=\\d( [a-z_]+=\\d+)+")
        assertTrue(lines.all(line::matches), lines.joinToString("\n"))
    }

    /** With the bundles of the real libraries, see `js-libraries/README.md`. */
    @Test
    fun `the marked calls of a real Metro bundle are counted`() {
        val bundle = Path.of(System.getenv("CBOMATIC_JS_LIBRARIES") ?: "src/test/resources/tmp-try")
            .resolve("96/app-metro-default_4.2.0_1.4.0_3.5.4.hbc")
        assumeTrue(Files.exists(bundle), "no bundles")
        val numbers = HbcMeasure.measure(bundle.readBytes())
        val (marked, found, noted) = listOf("marked", "found", "noted").map(numbers::getValue)
        assertEquals(listOf(24L, 24L), listOf(marked, found + noted))
        assertEquals(listOf(0L, 0L), listOf("silent", "wrong").map(numbers::getValue))
    }
}
