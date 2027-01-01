package dev.cbomatic.analyzers.plist

/**
 * A property list in one of its two file formats, chosen by the first bytes. The file is a stranger's: every limit of
 * [PlistLimits] ends the read with a [PlistError] and no tree, and no reader throws.
 */
internal object Plist {
    fun read(bytes: ByteArray, limits: PlistLimits = PlistLimits()): PlistResult {
        if (bytes.size > limits.maxBytes) return PlistResult(null, PlistError.TOO_LARGE, 0)
        val budget = Budget(limits.maxSteps)
        return try {
            val root = when {
                startsWith(bytes, "bplist") -> BinaryPlist(bytes, limits, budget).read()
                looksLikeXml(bytes) -> XmlPlist(limits, budget).read(bytes)
                else -> stop(PlistError.UNKNOWN_FORMAT)
            }
            PlistResult(root, null, budget.steps)
        } catch (e: Stop) {
            PlistResult(null, e.error, budget.steps)
        }
    }

    private fun startsWith(bytes: ByteArray, text: String) =
        bytes.size >= text.length && text.indices.all { bytes[it] == text[it].code.toByte() }

    private fun looksLikeXml(bytes: ByteArray): Boolean {
        var i = if (bytes.size >= 3 && bytes[0] == (-17).toByte() && bytes[1] == (-69).toByte() && bytes[2] == (-65).toByte()) 3 else 0
        while (i < bytes.size && bytes[i].toInt().toChar() in " \t\r\n") i++
        return i < bytes.size && bytes[i] == '<'.code.toByte()
    }
}

/** Ends a read; caught in [Plist.read] only. */
internal class Stop(val error: PlistError) : RuntimeException(null, null, false, false)

internal fun stop(error: PlistError): Nothing = throw Stop(error)

/** The work of one read. */
internal class Budget(private val max: Long) {
    var steps = 0L
        private set

    fun charge(n: Long) {
        if (n > max - steps) {
            steps = if (max == Long.MAX_VALUE) max else max + 1
            stop(PlistError.BUDGET)
        }
        steps += n
    }
}
