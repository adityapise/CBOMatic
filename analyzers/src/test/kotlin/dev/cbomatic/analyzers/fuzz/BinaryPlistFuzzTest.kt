package dev.cbomatic.analyzers.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.analyzers.plist.InfoPlist
import dev.cbomatic.analyzers.plist.Plist
import dev.cbomatic.analyzers.plist.PlistLimits
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The binary property list reader, and the Info.plist rules on what it reads. It declares no exception. */
class BinaryPlistFuzzTest {
    @FuzzTest
    fun read(data: ByteArray) = checkPlist("bplist00".toByteArray(), data)
}

/** The mutator owns what follows [header], so it cannot drift into the other format. Small limits keep runs short. */
internal fun checkPlist(header: ByteArray, data: ByteArray) {
    val bytes = if (data.size >= header.size && header.indices.all { data[it] == header[it] }) data else header + data
    val limits = PlistLimits(maxBytes = 1 shl 16, maxDepth = 16, maxValues = 2_000, maxSteps = 100_000)
    val result = Plist.read(bytes, limits)
    assertTrue((result.root == null) != (result.error == null), "a tree or an error, never both")
    assertTrue(result.steps <= limits.maxSteps + 1)
    assertEquals(result, Plist.read(bytes, limits), "a second read gives the same")
    assertEquals(InfoPlist.read(bytes, limits), InfoPlist.read(bytes, limits))
}
