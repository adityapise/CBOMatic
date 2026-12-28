package dev.cbomatic.cli

import dev.cbomatic.outputs.csv.StrictCsv
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

/** `--format rbi`: the CBOM Reference ID is the serial number of the CBOM of the same run. */
class RbiReferenceTest {
    @TempDir
    lateinit var dir: Path

    private fun scan(out: String, vararg options: String): Path {
        val (code, rec) = CliFx.real(dir, "scan", CliFx.smallApk.toString(), "-o", out, *options)
        assertEquals(0, code, rec.errText)
        return dir.resolve(out)
    }

    private fun reference(out: Path): String =
        StrictCsv.parse(Files.readAllBytes(out.resolve("internal/rbi-annex-iii.csv"))).single { it.firstOrNull() == "CBOM Reference ID" }[1]

    private fun serial(out: Path): String =
        Json.parseToJsonElement(Files.readString(out.resolve("submission/cbom.cdx.json"))).jsonObject.getValue("serialNumber").jsonPrimitive.content

    @Test
    fun `the reference is the serial number of the CBOM`() {
        val out = scan("random", "--format", "all,rbi")
        assertEquals(serial(out), reference(out))
    }

    @Test
    fun `the reference is the serial number of the CBOM with --reproducible`() {
        val out = scan("repro", "--format", "cdx,rbi", "--reproducible", "--as-of", "2026-12-26")
        assertEquals(serial(out), reference(out))
    }

    @Test
    fun `rbi alone writes no CBOM and says so`() {
        val out = scan("alone", "--format", "rbi")
        assertFalse(Files.exists(out.resolve("submission/cbom.cdx.json")))
        assertEquals("Vendor to confirm (no cbom.cdx.json was written in this run)", reference(out))
    }
}
