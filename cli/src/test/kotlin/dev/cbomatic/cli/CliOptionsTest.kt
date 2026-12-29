package dev.cbomatic.cli

import dev.cbomatic.engine.runner.OptionKeys
import dev.cbomatic.outputs.DefaultOutputSuite
import dev.cbomatic.api.ProductOptionKeys
import dev.cbomatic.api.Severity
import dev.cbomatic.engine.runner.FailOnCoverage
import dev.cbomatic.outputs.cyclonedx.CdxSerial
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** P20: `scan` options (§9.1, A.6): lists, precedence, value syntax, Clikt wiring, effective options. */
class CliOptionsTest {
    @TempDir
    lateinit var dir: Path

    private fun plan(vararg args: String): ScanPlan {
        val (code, rec, plan) = CliFx.plan(dir, "scan", "app.apk", *args)
        assertEquals(0, code, rec.errText)
        return assertNotNull(plan)
    }

    private fun error(vararg args: String): Pair<Int, String> {
        val (code, rec, plan) = CliFx.plan(dir, *args)
        assertNull(plan)
        assertTrue(rec.out.isEmpty(), "nothing on stdout for an error: ${rec.out}")
        return code to rec.errText
    }

    @Test
    fun `'--format cdx,md' and '--format cdx --format md' are equal`() {
        val a = plan("--format", "cdx,md")
        val b = plan("--format", "cdx", "--format", "md")
        val c = plan("--format", "report-md, cdx", "--format", "cdx")
        assertEquals(setOf("cdx", "report-md"), a.formats)
        assertEquals(a.formats, b.formats)
        assertEquals(a.formats, c.formats)
        assertEquals(a.effectiveOptions, b.effectiveOptions)
        assertEquals("cdx,report-md", a.effectiveOptions["format"])
    }

    @Test
    fun `--format all or no --format selects every writer`() {
        assertNull(plan().formats)
        assertNull(plan("--format", "cdx,all").formats)
        assertEquals("all", plan().effectiveOptions["format"])
        assertEquals(setOf("report-html"), plan("--format", "html").formats)
    }

    @Test
    fun `rbi is opt-in, and all,rbi adds it to the full list`() {
        assertEquals(setOf("rbi"), plan("--format", "rbi").formats)
        val both = plan("--format", "all,rbi")
        assertEquals(DefaultOutputSuite.FORMATS + DefaultOutputSuite.RBI, both.formats)
        assertEquals(both.formats, OptionKeys.formats(both.effectiveOptions["format"]), "the child reads the same list")
    }

    @Test
    fun `xlsx is opt-in, and all,xlsx adds it to the full list`() {
        assertEquals(setOf("xlsx"), plan("--format", "xlsx").formats)
        val both = plan("--format", "all,xlsx")
        assertEquals(DefaultOutputSuite.FORMATS + DefaultOutputSuite.XLSX, both.formats)
        assertEquals(both.formats, OptionKeys.formats(both.effectiveOptions["format"]), "the child reads the same list")
    }

    @Test
    fun `unknown --format token is CBM-E012 exit 2`() {
        val (code, err) = error("scan", "app.apk", "--format", "cdx,xls")
        assertEquals(2, code)
        assertTrue(err.startsWith("CBM-E012 - an option or its value is not valid: --format: unknown value 'xls'"), err)
        assertTrue(err.trimEnd().endsWith("See cbomatic scan --help."), err)
    }

    @Test
    fun `--subject-packages accepts repetition and comma lists, sorted and deduplicated`() {
        val p = plan("--subject-packages", "com.b.sdk,com.a.sdk", "--subject-packages", "com.a.sdk")
        assertEquals("com.a.sdk,com.b.sdk", p.effectiveOptions["subject-packages"])
    }

    @Test
    fun `defaults - gates, jobs, timeout, artefact role, columns`() {
        val p = plan()
        assertNull(p.gates.failOn)
        assertEquals(FailOnCoverage.MINIMAL, p.gates.failOnCoverage)
        assertFalse(p.gates.allowPartial)
        assertEquals(Duration.ofMinutes(10), p.timeout)
        assertEquals("unknown", p.effectiveOptions["artefact-role"])
        assertEquals("table9", p.effectiveOptions[ProductOptionKeys.SUBMISSION_COLUMNS])
        assertEquals("summary", p.effectiveOptions[ProductOptionKeys.APPENDIX_T])
        assertEquals("default", p.effectiveOptions["policy"])
        assertTrue(p.jobs in 1..4)
        assertEquals(emptyList(), p.settings.nonDefaultOptions)
    }

    @Test
    fun `gating, runtime and limit values follow the A6 syntax`() {
        val p = plan("--fail-on", "high", "--fail-on-coverage", "none", "--allow-partial", "--jobs", "2", "--timeout", "90s", "--max-dex", "128m", "--max-ratio", "300:1")
        assertEquals(Severity.HIGH, p.gates.failOn)
        assertEquals(FailOnCoverage.NONE, p.gates.failOnCoverage)
        assertTrue(p.gates.allowPartial)
        assertEquals(2, p.jobs)
        assertEquals(Duration.ofSeconds(90), p.timeout)
        assertEquals(listOf("max-dex=128m", "max-ratio=300"), p.settings.nonDefaultOptions)
        assertNull(plan("--timeout", "0").timeout)
    }

    @Test
    fun `bad values are CBM-E012 with the option name`() {
        for ((args, option) in listOf(
            listOf("--max-dex", "12x") to "--max-dex",
            listOf("--jobs", "0") to "--jobs",
            listOf("--timeout", "10") to "--timeout",
            listOf("--fail-on", "severe") to "--fail-on",
            listOf("--fail-on-coverage", "full") to "--fail-on-coverage",
            listOf("--app-signing-cert-sha256", "abc") to "--app-signing-cert-sha256",
            listOf("--spec", "1.6") to "--spec",
        )) {
            val (code, err) = error("scan", "app.apk", *args.toTypedArray())
            assertEquals(2, code, err)
            assertTrue(err.startsWith("CBM-E012 - an option or its value is not valid: $option"), err)
        }
    }

    @Test
    fun `Clikt usage errors are CBM-E012 exit 2, without Clikt's Error prefix`() {
        for (args in listOf(arrayOf("scan"), arrayOf("scan", "a.apk", "--frobnicate"), arrayOf("scan", "a.apk", "--artefact-role", "beta"), arrayOf("nosuch"))) {
            val (code, err) = error(*args)
            assertEquals(2, code, err)
            assertTrue(err.startsWith("CBM-E012 - "), err)
            assertFalse(err.contains("Error: "), err)
        }
    }

    @Test
    fun `CBOMATIC_HEAP is checked - bad value CBM-E012`() {
        val (code, rec, _) = CliFx.plan(dir, "scan", "app.apk", env = mapOf("CBOMATIC_HEAP" to "lots"))
        assertEquals(2, code)
        assertTrue(rec.errText.startsWith("CBM-E012 - an option or its value is not valid: CBOMATIC_HEAP"), rec.errText)
        assertEquals("3g", CliFx.plan(dir, "scan", "app.apk", env = mapOf("CBOMATIC_HEAP" to "3g")).third?.heap)
    }

    @Test
    fun `help prints on stdout and exits 0`() {
        val (code, rec, _) = CliFx.plan(dir, "scan", "--help")
        assertEquals(0, code)
        val help = rec.out.toString()
        for (text in listOf("Output", "Gating", "Product facts (CLI > supplement > default)", "--supplier", "metadata.supplier", "--submission-columns", "Exit codes")) {
            assertTrue(help.contains(text), "help lacks $text")
        }
    }

    @Test
    fun `product flags go into the effective options, --vendor is an alias of --supplier`() {
        val p = plan("--vendor", "Example Fintech", "--author", "Compliance", "--origin", "India", "--license", "Proprietary", "--app-signing-cert-sha256", "AB:" + "c".repeat(62))
        assertEquals("Example Fintech", p.effectiveOptions[ProductOptionKeys.SUPPLIER])
        assertEquals("Compliance", p.effectiveOptions[ProductOptionKeys.AUTHOR])
        assertEquals("India", p.effectiveOptions[ProductOptionKeys.ORIGIN])
        assertEquals("Proprietary", p.effectiveOptions[ProductOptionKeys.LICENSE])
        assertEquals("ab" + "c".repeat(62), p.effectiveOptions[ProductOptionKeys.APP_SIGNING_CERT])
    }

    @Test
    fun `product precedence - CLI flag over supplement product over default`() {
        val supplement = dir.resolve("s.yaml")
        Files.writeString(
            supplement,
            "schemaVersion: 1\nproduct:\n  supplier: \"From File\"\n  license: \"File licence\"\n  name: \"PayKit\"\n",
        )
        val p = plan("--supplement", "s.yaml", "--supplier", "From CLI")
        assertEquals("From CLI", p.effectiveOptions[ProductOptionKeys.SUPPLIER])
        assertEquals("File licence", p.effectiveOptions[ProductOptionKeys.LICENSE])
        assertEquals("PayKit", p.effectiveOptions[ProductOptionKeys.PRODUCT_NAME])
        assertEquals("SDK", plan("--supplement", "s.yaml", "--subject-name", "SDK").effectiveOptions[ProductOptionKeys.PRODUCT_NAME])
        assertNull(p.effectiveOptions[ProductOptionKeys.AUTHOR])
        assertNotNull(p.supplement)
    }

    @Test
    fun `no paths in the effective options`() {
        val policy = dir.resolve("pack.yaml")
        Files.write(policy, requireNotNull(javaClass.getResourceAsStream("/cbomatic/policy/default.yaml")).readBytes())
        val p = plan("-o", "out", "--temp-dir", "t", "--policy", "pack.yaml")
        assertEquals("custom", p.effectiveOptions["policy"])
        assertTrue(p.pack.ref.custom)
        assertTrue(p.effectiveOptions.values.none { it.contains(dir.toString()) || it.endsWith(".yaml") }, p.effectiveOptions.toString())
    }

    @Test
    fun `a changed --supplier changes the reproducible serial number (P18 open point)`() {
        val a = plan("--supplier", "A Ltd").effectiveOptions
        val b = plan("--supplier", "B Ltd").effectiveOptions
        assertNotEquals(CdxSerial.optionsHash(a, "2027-04-16"), CdxSerial.optionsHash(b, "2027-04-16"))
        assertEquals(CdxSerial.optionsHash(a, "2027-04-16"), CdxSerial.optionsHash(plan("--supplier", "A Ltd").effectiveOptions, "2027-04-16"))
    }
}
