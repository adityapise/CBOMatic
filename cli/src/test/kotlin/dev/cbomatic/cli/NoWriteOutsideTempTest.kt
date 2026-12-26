package dev.cbomatic.cli

import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Path
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/**
 * NFR-3, §4.6: entry names never become file paths. [HostileFixturesTest] checks the file lists after every fixture;
 * here the inputs carry hostile names at the places where a scan does write temp files (spilled splits, the spool).
 */
class NoWriteOutsideTempTest {
    @TempDir
    lateinit var dir: Path

    @Test
    fun `a spilled split with hostile names leaves only a content-hash file, which is deleted`() {
        // Over 64 MB, so the split is spilled; it holds the zip-slip names, and so does the .apks around it.
        val split = BaseApp.apk().apply { HostileNames.slip.forEach { add(it, ByteArray(10)) } }
            .add("assets/big.bin", ByteArray(65 shl 20), ZipBuilder.STORED).build()
        val name = "splits/..\\..\\${HostileNames.MARKER}.apk"
        val apks = BaseApp.apks(listOf(name), mapOf(name to split)).apply { HostileNames.slip.forEach { add(it, split.copyOf(100)) } }
        val scan = HostileScan(dir)
        val (code, rec) = scan.run(apks.build(), "app.apks", listOf("--max-ratio", "100000"))
        assertEquals(0, code, rec.errText)
        scan.assertNothingElseWritten()
        val temp = scan.logged(TempListingChild.PREFIX)
        assertEquals(1, temp.count { it.startsWith("nested/") }, temp.toString())
        assertTrue(temp.any { it.startsWith("spool/") } && "job.json" in temp, "the child listed its temp files: $temp")
        assertTrue(temp.none { HostileNames.MARKER in it }, temp.toString())
    }

    @Test
    fun `the fallback leaves nothing behind either`() {
        val scan = HostileScan(dir)
        val apk = BaseApp.apk().apply { HostileNames.slip.forEach { add(it, Base64.getEncoder().encode(ByteArray(300))) } }.build()
        val (code, rec) = scan.run(apk, "app.apk", launcher = HostileScan.DYING)
        assertEquals(4, code, rec.errText)
        scan.assertNothingElseWritten()
    }
}
