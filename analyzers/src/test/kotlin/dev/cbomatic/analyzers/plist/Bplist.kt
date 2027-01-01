package dev.cbomatic.analyzers.plist

import java.io.ByteArrayOutputStream

/** Writes a binary property list object by object, also a damaged one. Object 0 is the top unless said otherwise. */
internal class Bplist(private val offsetSize: Int = 4, private val refSize: Int = 2) {
    val objects = ArrayList<ByteArray>()

    fun add(body: ByteArray): Int = objects.size.also { objects.add(body) }

    fun number(value: Long, size: Int): ByteArray = ByteArray(size) { (value ushr (8 * (size - 1 - it))).toByte() }

    private fun head(kind: Int, count: Int): ByteArray =
        if (count < 15) byteArrayOf((kind shl 4 or count).toByte())
        else byteArrayOf((kind shl 4 or 15).toByte(), 0x12) + number(count.toLong(), 4)

    fun text(s: String) = head(5, s.length) + s.toByteArray(Charsets.US_ASCII)
    fun utf16(s: String) = head(6, s.length) + s.toByteArray(Charsets.UTF_16BE)
    fun array(vararg refs: Int) = head(10, refs.size) + refs.fold(ByteArray(0)) { a, r -> a + number(r.toLong(), refSize) }
    fun dict(vararg pairs: Pair<Int, Int>): ByteArray =
        head(13, pairs.size) + (pairs.map { it.first } + pairs.map { it.second })
            .fold(ByteArray(0)) { a, r -> a + number(r.toLong(), refSize) }

    fun bytes(top: Int = 0, offsets: (List<Long>) -> List<Long> = { it }): ByteArray {
        val out = ByteArrayOutputStream()
        out.write("bplist00".toByteArray(Charsets.US_ASCII))
        val at = objects.map { body -> out.size().toLong().also { out.write(body) } }
        val table = out.size().toLong()
        val entries = offsets(at)
        for (o in entries) out.write(number(o, offsetSize))
        out.write(ByteArray(6))
        out.write(offsetSize)
        out.write(refSize)
        out.write(number(entries.size.toLong(), 8))
        out.write(number(top.toLong(), 8))
        out.write(number(table, 8))
        return out.toByteArray()
    }
}

internal const val APPLE_DOCTYPE =
    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"

internal fun xml(body: String, doctype: String = APPLE_DOCTYPE): ByteArray =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n$doctype\n<plist version=\"1.0\">$body</plist>\n".toByteArray()

/** XML of nested maps, lists, texts and booleans. */
internal fun xmlOf(value: Any): String = when (value) {
    is Map<*, *> -> value.entries.joinToString("", "<dict>", "</dict>") { "<key>${escape("${it.key}")}</key>" + xmlOf(it.value!!) }
    is List<*> -> value.joinToString("", "<array>", "</array>") { xmlOf(it!!) }
    is Boolean -> if (value) "<true/>" else "<false/>"
    is Int -> "<integer>$value</integer>"
    else -> "<string>${escape("$value")}</string>"
}

private fun escape(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
