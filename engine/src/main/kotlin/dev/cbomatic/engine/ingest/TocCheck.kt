package dev.cbomatic.engine.ingest

import com.google.protobuf.CodedInputStream
import com.google.protobuf.InvalidProtocolBufferException
import com.google.protobuf.WireFormat
import dev.cbomatic.api.Limits

/**
 * `toc.pb` check (A.19): every `apk_description.path` across all variants and APK sets. The file is walked, not parsed
 * into objects: the 512 MB parent reads it too, and a few MB can hold millions of empty messages.
 */
public object TocCheck {
    /** Protobuf nesting limit (§4.4 parsers). */
    public const val RECURSION_LIMIT: Int = 64

    /** Field numbers from a `BuildApksResult` down to the path: `variant`, `apk_set`, `apk_description`, `path`. */
    private val PATH = listOf(1, 2, 2, 2)

    /**
     * All APK paths `toc.pb` names, sorted; null if the bytes are not a readable `BuildApksResult`. More than
     * `--max-pb-messages` messages, or more paths than an archive may have entries, throw [ZipLimitException].
     */
    public fun apkPaths(toc: ByteArray, limits: Limits): List<String>? = try {
        val walk = Walk(CodedInputStream.newInstance(toc).apply { setRecursionLimit(RECURSION_LIMIT) }, limits)
        walk.message(0)
        walk.paths.sorted()
    } catch (_: InvalidProtocolBufferException) {
        null
    }

    private class Walk(private val input: CodedInputStream, private val limits: Limits) {
        val paths = mutableSetOf<String>()
        private var messages = 0L

        fun message(level: Int) {
            if (++messages > limits.maxPbMessages) throw ZipLimitException("LIMIT-PB-MESSAGES", TOC)
            while (true) {
                val tag = input.readTag()
                if (tag == 0) return
                val delimited = WireFormat.getTagWireType(tag) == WireFormat.WIRETYPE_LENGTH_DELIMITED
                when {
                    !delimited || WireFormat.getTagFieldNumber(tag) != PATH[level] ->
                        if (!input.skipField(tag)) throw InvalidProtocolBufferException("unexpected end group")
                    level == PATH.lastIndex -> path(input.readStringRequireUtf8())
                    else -> {
                        val outer = input.pushLimit(input.readRawVarint32())
                        message(level + 1)
                        input.checkLastTagWas(0)
                        input.popLimit(outer)
                    }
                }
            }
        }

        private fun path(p: String) {
            if (p.isNotEmpty() && paths.add(p) && paths.size > limits.maxEntries) throw ZipLimitException(IngestCodes.LIMIT_ENTRIES, TOC)
        }
    }

    private const val TOC = "toc.pb"
}
