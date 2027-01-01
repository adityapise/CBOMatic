package dev.cbomatic.analyzers.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.analyzers.macho.MachoCodeState
import dev.cbomatic.analyzers.macho.MachoCrypto
import dev.cbomatic.analyzers.macho.MachoCryptoResult
import dev.cbomatic.analyzers.macho.MachoCryptoRole
import dev.cbomatic.analyzers.macho.MachoReader
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Crypto calls of a Mach-O file: a finding only at a call to a name of the table, unknown never as zero, two runs equal. */
class MachoCryptoFuzzTest {
    @FuzzTest(maxDuration = "10m")
    fun read(data: ByteArray) {
        val file = MachoReader(BUDGET).read(data)
        val result = MachoCrypto.read(file, "App", null)
        assertEquals(result.render(), MachoCrypto.read(MachoReader(BUDGET).read(data), "App", null).render(), "two runs")
        val code = file.image?.code
        assertEquals(code == null, result.code == MachoCodeState.ENCRYPTED || result.code == MachoCodeState.NOT_READ)
        assertEquals(code == null, result.withoutCall == null)
        assertTrue(result.imports.all { (it.calls == null) == (code == null) && (it.api != null) == (it.role == MachoCryptoRole.API) })
        assertTrue(result.findings.size.toLong() == minOf(result.findingCount, MachoCrypto.MAX_FINDINGS.toLong()), "all or the most")
        assertTrue(result.findings.zipWithNext().all { (a, b) -> a.loc.offset!! < b.loc.offset!! }, "by address, each once")
        val calls = code?.uses.orEmpty().filter { it.kind.isCall }.associate { it.address to it.slot.import }
        val apis = result.imports.associate { it.import to it.api }
        assertTrue(result.findings.all { it.sinkApi == apis[calls[it.loc.offset]] }, "at a call of this function")
        assertTrue(result.typeLookups >= 0 && result.findingCount + result.typeLookups <= calls.size, "each call at most once")
        assertEquals(result.imports.filter { (it.calls ?: 0) > 0 }.mapNotNull { it.api }.toSet(), result.findings.map { it.sinkApi }.toSet(), "no called one is lost")
    }

    private fun MachoCryptoResult.render() = "$findings $findingCount $typeLookups $imports $withoutCall $importsComplete $code $slicesNotAnalysed"

    private companion object {
        const val BUDGET = 100_000L
    }
}
