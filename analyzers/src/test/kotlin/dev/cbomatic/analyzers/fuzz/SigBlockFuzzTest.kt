package dev.cbomatic.analyzers.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.analyzers.signing.RawInput
import dev.cbomatic.analyzers.signing.Scheme
import dev.cbomatic.analyzers.signing.SigningBlockException
import dev.cbomatic.analyzers.signing.SigningBlockReader
import kotlin.test.assertTrue

/** §10 #13 signing-block reader: the input as a whole APK and as one signer list; only [SigningBlockException] is thrown. */
class SigBlockFuzzTest {
    @FuzzTest
    fun read(data: ByteArray) {
        accept {
            val block = SigningBlockReader.read(raw(data), MAX_BLOCK) ?: return@accept
            assertTrue(block.offset >= 0 && block.offset + block.totalSize <= data.size, "block inside the file")
            for (p in block.pairs) Scheme.of(p.id)?.let { signers(it, p.value) }
        }
        Scheme.entries.forEach { signers(it, data) }
    }

    private fun signers(scheme: Scheme, value: ByteArray) = accept {
        for (s in SigningBlockReader.signers(scheme, value)) {
            s.attributes.forEach { it.intValue }
            accept { s.lineage() }
        }
    }

    private fun raw(b: ByteArray) = RawInput(b.size.toLong()) { pos, dst, off, len ->
        if (pos >= b.size) {
            -1
        } else {
            minOf(len.toLong(), b.size - pos).toInt().also { b.copyInto(dst, off, pos.toInt(), pos.toInt() + it) }
        }
    }

    private inline fun accept(block: () -> Unit) {
        try {
            block()
        } catch (_: SigningBlockException) {
            return
        }
    }

    private companion object {
        const val MAX_BLOCK = 1L shl 20
    }
}
