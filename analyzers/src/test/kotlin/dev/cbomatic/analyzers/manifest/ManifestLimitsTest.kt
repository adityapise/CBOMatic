package dev.cbomatic.analyzers.manifest

import com.android.aapt.Resources.XmlNode
import com.google.protobuf.CodedInputStream
import com.google.protobuf.InvalidProtocolBufferException
import com.sun.management.ThreadMXBean
import dev.cbomatic.analyzers.manifest.ManifestTestSupport.aab
import dev.cbomatic.analyzers.manifest.ManifestTestSupport.apk
import dev.cbomatic.analyzers.manifest.ManifestTestSupport.run
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.InputKind
import dev.cbomatic.fixtures.PbBuilder
import dev.cbomatic.fixtures.android.AppSpec
import dev.cbomatic.fixtures.android.AxmlBuilder
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView
import java.lang.management.ManagementFactory
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ManifestLimitsTest {
    private val limits = FakeContext.DEFAULT_LIMITS

    private val mx = ManagementFactory.getThreadMXBean() as ThreadMXBean

    private fun allocated(block: () -> Unit): Long {
        val id = @Suppress("DEPRECATION") Thread.currentThread().id
        val before = mx.getThreadAllocatedBytes(id)
        block()
        return mx.getThreadAllocatedBytes(id) - before
    }

    /** The real manifest with its first string pool's count patched to 2^31 - 1. */
    private fun bombedAxml(): ByteArray = AxmlBuilder.claimPoolStrings(AxmlBuilder.apk(AppSpec()).manifest, Int.MAX_VALUE.toUInt())

    @Test
    fun `an AXML pool claiming 2^31 strings is a clean limit with no allocation for the claim`() {
        val b = bombedAxml()
        var e: ParseLimitException? = null
        val bytes = allocated { e = assertFailsWith<ParseLimitException> { ResChunkCheck.check(b, limits, "AndroidManifest.xml") } }
        assertEquals("LIMIT-POOL-STRINGS", e!!.code)
        assertTrue(bytes < 64 * 1024, "allocated $bytes bytes")
    }

    @Test
    fun `a pool count larger than its bytes can hold is malformed even under the limit`() {
        val b = bombedAxml()
        assertFailsWith<MalformedResourceException> { ResChunkCheck.check(b, limits.copy(maxPoolStrings = Long.MAX_VALUE), "AndroidManifest.xml") }
    }

    @Test
    fun `through the analyzer - BUDGET_EXCEEDED and LIMIT-HIT, no OOM`() {
        val files = MapArtifactView.unzip(AxmlBuilder.apk(AppSpec()).zip.build()).toMutableMap()
        files["AndroidManifest.xml"] = bombedAxml()
        val r = run(MapArtifactView(InputKind.APK, mapOf("" to files)))
        val d = r.result.diagnostics.single()
        assertEquals(Triple("LIMIT-POOL-STRINGS", DiagnosticStatus.BUDGET_EXCEEDED, listOf("AndroidManifest.xml")), Triple(d.code, d.status, d.affectedFiles))
        val s = r.result.coverageSignals.single()
        assertEquals(Triple("LIMIT-HIT", "LIMIT-POOL-STRINGS", CoverageLevel.REDUCED), Triple(s.code, s.detail, s.affects))
        assertEquals(emptyMap(), r.set.byContainer)
    }

    /** `ResourceTable` with 3 M empty `package` messages (field 2, repeated): `12 00` × 3 M. */
    private fun emptyMessageBomb(n: Int = 3_000_000): ByteArray = PbBuilder.messageBomb(2, n)

    @Test
    fun `protobuf with 3 M empty repeated messages is a clean limit with no allocation per message`() {
        val b = emptyMessageBomb()
        var e: ParseLimitException? = null
        val bytes = allocated { e = assertFailsWith<ParseLimitException> { PbMessageCount.count(b, 2_000_000, "base/resources.pb") } }
        assertEquals("LIMIT-PB-MESSAGES", e!!.code)
        assertTrue(bytes < 64 * 1024, "allocated $bytes bytes")
        assertEquals(1_000_000, PbMessageCount.count(emptyMessageBomb(1_000_000), 2_000_000, "x"))
    }

    @Test
    fun `through the analyzer - the AAB module reports LIMIT-PB-MESSAGES`() {
        val view = aab()
        val files = view.containers.associateWith { c -> view.entries().filter { it.container == c }.associate { it.path to view.bytes(it, Long.MAX_VALUE) } }.toMutableMap()
        files["base/"] = files.getValue("base/") + ("resources.pb" to emptyMessageBomb())
        val r = run(MapArtifactView(InputKind.AAB, files))
        val d = r.result.diagnostics.single()
        assertEquals(Triple("LIMIT-PB-MESSAGES", DiagnosticStatus.BUDGET_EXCEEDED, listOf("base/resources.pb")), Triple(d.code, d.status, d.affectedFiles))
        assertTrue(r.result.coverageSignals.any { it.code == "LIMIT-HIT" && it.detail == "LIMIT-PB-MESSAGES" })
    }

    @Test
    fun `the counter accepts real protobuf and the parser stops at recursion depth 64`() {
        val ok = PbBuilder.deepXml(20)
        assertTrue(PbMessageCount.count(ok, 2_000_000, "x") >= 19)
        val deep = PbBuilder.deepXml(100)
        PbMessageCount.count(deep, 2_000_000, "x")
        assertFailsWith<InvalidProtocolBufferException> {
            XmlNode.parseFrom(CodedInputStream.newInstance(deep).apply { setRecursionLimit(PbMessageCount.RECURSION_LIMIT) })
        }
    }

    @Test
    fun `a truncated manifest is MANIFEST-MALFORMED, not a crash`() {
        val files = MapArtifactView.unzip(AxmlBuilder.apk(AppSpec()).zip.build()).toMutableMap()
        files["AndroidManifest.xml"] = files.getValue("AndroidManifest.xml").copyOf(40)
        val d = run(MapArtifactView(InputKind.APK, mapOf("" to files))).result.diagnostics.single()
        assertEquals("MANIFEST-MALFORMED" to DiagnosticStatus.FAILED, d.code to d.status)
        assertTrue(run(apk()).result.diagnostics.isEmpty())
    }

    /** ARSCLib creates one package object per claimed package before it reads any (found by AxmlFuzzTest). */
    @Test
    fun `a table claiming 2^31 packages, or a file that is no table, is malformed, no OOM`() {
        val apk = AxmlBuilder.apk(AppSpec())
        val claim = apk.arsc.copyOf().also { it[11] = 0x7f }
        for (arsc in listOf(claim, apk.manifest)) {
            val files = MapArtifactView.unzip(apk.zip.build()) + ("resources.arsc" to arsc)
            val d = run(MapArtifactView(InputKind.APK, mapOf("" to files))).result.diagnostics.single()
            assertEquals(Triple("MANIFEST-MALFORMED", DiagnosticStatus.FAILED, listOf("resources.arsc")), Triple(d.code, d.status, d.affectedFiles))
        }
    }

    /** ARSCLib allocates the length a string claims (found by AxmlFuzzTest). */
    @Test
    fun `a string longer than its pool, or string data outside the pool, is malformed`() {
        val manifest = AxmlBuilder.apk(AppSpec()).manifest
        // The first string offset is at byte 36: 2^32 - 8.
        val offset = manifest.copyOf().also { byteArrayOf(-8, -1, -1, -1).copyInto(it, 36) }
        for (b in listOf(AxmlBuilder.claimStringLength(manifest), AxmlBuilder.wrapStringStart(manifest), offset)) {
            assertFailsWith<MalformedResourceException> { ResChunkCheck.check(b, limits, "AndroidManifest.xml") }
        }
    }

    private fun le(size: Int, fill: ByteBuffer.() -> Unit): ByteArray = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN).apply(fill).array()

    /** An XML file with a UTF-16 pool of [count] strings that all start at the same [chars] characters. */
    private fun sharedPool(count: Int, chars: Int): ByteArray {
        val pool = 28 + 4 * count + 2 + 2 * chars + 2
        return le(8 + pool) {
            putShort(3).putShort(8).putInt(8 + pool)
            putShort(1).putShort(28).putInt(pool).putInt(count).putInt(0).putInt(0).putInt(28 + 4 * count).putInt(0)
            position(position() + 4 * count)
            putShort(chars.toShort())
        }
    }

    @Test
    fun `strings that share one long text count towards the limit, a few shared ones do not`() {
        ResChunkCheck.check(sharedPool(3, 1000), limits, "x")
        val e = assertFailsWith<ParseLimitException> { ResChunkCheck.check(sharedPool(1000, 30_000), limits, "x") }
        assertEquals("LIMIT-POOL-STRINGS", e.code)
    }

    /** ARSCLib gives a null name for a name index outside the pool (found by AxmlFuzzTest). */
    @Test
    fun `resources without a name are left out of the table`() {
        val apk = AxmlBuilder.apk(AppSpec())
        fun table(arsc: ByteArray) = checkNotNull(ApkFrontEnd({ if (it == "resources.arsc") arsc else apk.manifest }, limits).load().resources)
        assertEquals("app_name", table(apk.arsc).name(apk.ids.labelId)?.name)
        val t = table(AxmlBuilder.badEntryNames(apk.arsc))
        assertNull(t.name(apk.ids.labelId))
        assertEquals(emptyList(), t.strings().toList())
        assertEquals(emptyList(), t.xmlResources())
    }

    /** ARSCLib allocates attribute count × attribute size (found by AxmlFuzzTest). */
    @Test
    fun `an element claiming more attribute bytes than it has is malformed`() {
        ResChunkCheck.check(AxmlBuilder.nscXml(false), limits, "x")
        val b = AxmlBuilder.claimAttributeSize(AxmlBuilder.nscXml(false))
        assertFailsWith<MalformedResourceException> { ResChunkCheck.check(b, limits, "x") }
    }

    /** A table with one type chunk (32-bit offsets) holding one bag entry with room for 2 values that claims [values]. */
    private fun bag(values: Int, configSize: Int = 4): ByteArray {
        val type = 24 + 4 + 16 + 2 * 12
        return le(12 + type) {
            putShort(2).putShort(12).putInt(12 + type).putInt(0)
            putShort(0x201).putShort(24).putInt(type).putInt(1).putInt(1).putInt(28).putInt(configSize)
            putInt(0)
            putShort(16).putShort(1).putInt(0).putInt(0).putInt(values)
        }
    }

    @Test
    fun `a bag entry claiming more values than fit, or a config larger than its header, is malformed`() {
        ResChunkCheck.checkTable(bag(2), limits, "x")
        assertFailsWith<MalformedResourceException> { ResChunkCheck.checkTable(bag(2, configSize = 0x7fffffff), limits, "x") }
        for (flags in listOf(0x1, 0x9)) {
            val b = AxmlBuilder.claimBagValues(AxmlBuilder.apk(AppSpec()).arsc, flags)
            assertFailsWith<MalformedResourceException> { ResChunkCheck.checkTable(b, limits, "x") }
        }
        for (claim in listOf(3, Int.MAX_VALUE, -1)) {
            assertFailsWith<MalformedResourceException> { ResChunkCheck.checkTable(bag(claim), limits, "x") }
        }
        val cut = AxmlBuilder.cutBag(AxmlBuilder.apk(AppSpec()).arsc)
        assertFailsWith<MalformedResourceException> { ResChunkCheck.checkTable(cut, limits, "x") }
    }

    /** 0xffff means "no entry"; read as an offset it points to 0x3fffc, which is inside a large chunk. */
    @Test
    fun `an absent entry in a type chunk with 16-bit offsets is not read`() {
        val type = 24 + 4 + 0x3fffc + 16
        val b = le(12 + type) {
            putShort(2).putShort(12).putInt(12 + type).putInt(0)
            putShort(0x201).putShort(24).putInt(type).put(1).put(2).putShort(0).putInt(2).putInt(28).putInt(4)
            putShort(-1).putShort(-1)
            position(limit() - 16)
            putShort(16).putShort(1).putInt(0).putInt(0).putInt(-1)
        }
        ResChunkCheck.checkTable(b, limits, "x")
    }

    /** Android ignores the type of the outer chunk; packers change it to break tools. */
    @Test
    fun `the pool limit holds in an AXML file with another outer chunk type`() {
        val b = bombedAxml().also { it[0] = 0 }
        assertFailsWith<ParseLimitException> { ResChunkCheck.check(b, limits, "AndroidManifest.xml") }
    }

    private fun u16(b: ByteArray, p: Int) = (b[p].toInt() and 0xff) or (b[p + 1].toInt() and 0xff shl 8)

    private fun u32(b: ByteArray, p: Int) = u16(b, p) or (u16(b, p + 2) shl 16)

    /** A real table with the package's type-name pool ([which] 0) or key-name pool (1) given the type [type]. */
    private fun retyped(which: Int, type: Int = 0x101, styles: Int? = null): ByteArray {
        val b = AxmlBuilder.apk(AppSpec()).arsc.copyOf()
        var p = 12
        while (u16(b, p) != 0x200) p += u32(b, p + 4)
        p += u16(b, p + 2)
        repeat(which) { p += u32(b, p + 4) }
        assertEquals(1, u16(b, p), "no string pool")
        val at = ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN)
        at.putShort(p, type.toShort())
        if (styles != null) at.putInt(p + 12, styles)
        return b
    }

    /** ARSCLib reads the two pools of a package by their position, whatever type they have (found by AxmlFuzzTest). */
    @Test
    fun `a type-name pool with another chunk type is checked as a pool`() {
        assertFailsWith<MalformedResourceException> { ResChunkCheck.checkTable(retyped(0, styles = 0x04000000), limits, "x") }
    }

    @Test
    fun `a key-name pool with another chunk type is checked as a pool`() {
        assertFailsWith<MalformedResourceException> { ResChunkCheck.checkTable(retyped(1, styles = 0x04000000), limits, "x") }
    }

    /** Only the claims are refused: a sound pool with a wrong type is read as before. */
    @Test
    fun `a table whose name pools have another chunk type is still read`() {
        val apk = AxmlBuilder.apk(AppSpec())
        for (which in 0..1) {
            val arsc = retyped(which)
            val table = checkNotNull(ApkFrontEnd({ if (it == "resources.arsc") arsc else apk.manifest }, limits).load().resources)
            assertEquals("app_name", table.name(apk.ids.labelId)?.name)
        }
    }

    private fun ByteBuffer.chunk(type: Int, headerSize: Int, size: Int) = putShort(type.toShort()).putShort(headerSize.toShort()).putInt(size)

    /** A pool without strings or styles; [styles] is what it claims. */
    private fun ByteBuffer.emptyPool(styles: Int = 0) {
        chunk(1, 28, 28).putInt(0).putInt(styles).putInt(0).putInt(28).putInt(0)
    }

    /**
     * A table with one package of the header size [packageHeader] and two empty name pools at byte 284, the first one
     * claiming [styles]. With a header under 284 a chunk of an unknown type behind it covers the rest of the package.
     */
    private fun shortPackage(packageHeader: Int, styles: Int): ByteArray {
        val size = 284 + 2 * 28
        return le(12 + size) {
            chunk(2, 12, 12 + size).putInt(1)
            chunk(0x200, packageHeader, size)
            if (packageHeader < 284) chunk(0x7fff, 8, size - packageHeader)
            position(12 + 284)
            emptyPool(styles)
            emptyPool()
        }
    }

    /** ARSCLib reads all 284 bytes of a package header, whatever size it claims. */
    @Test
    fun `a package header too small to hold its fields is malformed`() {
        ResChunkCheck.checkTable(shortPackage(284, 0), limits, "x")
        assertFailsWith<MalformedResourceException> { ResChunkCheck.checkTable(shortPackage(8, 0x04000000), limits, "x") }
    }

    /** A table with an overlayable of the header size [header] whose one policy claims [ids] resource ids (room for 1). */
    private fun overlayable(ids: Int, header: Int = 1032): ByteArray {
        val size = 1032 + 20
        val pack = 288 + 2 * 28 + size
        return le(12 + pack) {
            chunk(2, 12, 12 + pack).putInt(1)
            chunk(0x200, 288, pack)
            position(12 + 288)
            emptyPool()
            emptyPool()
            val at = position()
            chunk(0x204, header, size)
            if (header < 1032) chunk(0x7fff, 8, size - header)
            position(at + 1032)
            chunk(0x205, 16, 20).putInt(1).putInt(ids)
        }
    }

    /** ARSCLib reads the policies inside an overlayable. */
    @Test
    fun `a policy inside an overlayable claiming more ids than it has is malformed`() {
        ResChunkCheck.checkTable(overlayable(1), limits, "x")
        assertFailsWith<MalformedResourceException> { ResChunkCheck.checkTable(overlayable(0x04000000), limits, "x") }
        assertFailsWith<MalformedResourceException> { ResChunkCheck.checkTable(overlayable(0x04000000, header = 8), limits, "x") }
    }

    /** An XML file holding [depth] XML files one inside another, the innermost with a pool claiming [styles]. */
    private fun nested(depth: Int, styles: Int): ByteArray {
        val size = 8 * (depth + 1) + 28
        return le(size) {
            for (i in 0..depth) chunk(3, 8, size - 8 * i)
            emptyPool(styles)
        }
    }

    /** ARSCLib reads an XML file inside an XML file, to any depth. */
    @Test
    fun `XML files nested deeper than the check looks are malformed`() {
        ResChunkCheck.check(nested(3, 0), limits, "x")
        for (depth in listOf(3, 4, 40)) {
            assertFailsWith<MalformedResourceException> { ResChunkCheck.check(nested(depth, 0x04000000), limits, "x") }
        }
    }

    /** A pool with [count] styles that all start at the same [spans] spans. */
    private fun sharedStyles(count: Int, spans: Int): ByteArray {
        val pool = 28 + 4 * count + 12 * spans + 4
        return le(8 + pool) {
            chunk(3, 8, 8 + pool)
            chunk(1, 28, pool).putInt(0).putInt(count).putInt(0).putInt(0).putInt(28 + 4 * count)
            position(position() + 4 * count + 12 * spans)
            putInt(-1)
        }
    }

    /** ARSCLib creates an object per span for every style, shared or not. */
    @Test
    fun `styles that share one long span list count towards the limit, a few shared ones do not`() {
        ResChunkCheck.check(sharedStyles(3, 100), limits, "x")
        val e = assertFailsWith<ParseLimitException> { ResChunkCheck.check(sharedStyles(2000, 2000), limits, "x") }
        assertEquals("LIMIT-POOL-STRINGS", e.code)
    }

    /** A table with one type chunk (36-byte header) of [flags] and [count] entries; [body] follows the header. */
    private fun typeTable(flags: Int, count: Int, entriesStart: Int, body: ByteArray): ByteArray {
        val type = 36 + body.size
        val pack = 288 + 2 * 28 + type
        return le(12 + pack) {
            chunk(2, 12, 12 + pack).putInt(1)
            chunk(0x200, 288, pack).putInt(0x7f)
            position(12 + 288)
            emptyPool()
            emptyPool()
            chunk(0x201, 36, type).put(1).put(flags.toByte()).putShort(0).putInt(count).putInt(entriesStart).putInt(16)
            position(position() + 12)
            put(body)
        }
    }

    /** With both flags set ARSCLib reads 32-bit offsets. */
    @Test
    fun `a bag behind a type chunk with both offset flags is checked`() {
        fun table(claim: Int) = typeTable(3, 1, 40, le(36) {
            putInt(16)
            putShort(8)
            position(20)
            putShort(16).putShort(1).putInt(0).putInt(0).putInt(claim)
        })
        ResChunkCheck.checkTable(table(0), limits, "x")
        assertFailsWith<MalformedResourceException> { ResChunkCheck.checkTable(table(0x04000000), limits, "x") }
    }

    /** ARSCLib allocates the header size each entry claims, shared or not. */
    @Test
    fun `plain entries that share one large header count towards the limit`() {
        val n = 32_000
        val b = typeTable(2, n, 36 + 2 * n, le(2 * n + 0xffff + 9) { position(2 * n); putShort(0xffff.toShort()) })
        assertFailsWith<MalformedResourceException> { ResChunkCheck.checkTable(b, limits, "x") }
    }

    private fun attributes(n: Int, valueSize: Int, start: Int = 20): ByteArray {
        val element = 36 + 20 * n + 70_000
        val size = 8 + 28 + element + 24
        return le(size) {
            chunk(3, 8, size)
            emptyPool()
            chunk(0x102, 16, element).putInt(1).putInt(-1).putInt(-1).putInt(-1)
            putShort(start.toShort()).putShort(20).putShort(n.toShort()).putShort(0).putInt(0)
            repeat(n) { putInt(-1).putInt(-1).putInt(-1).putShort(valueSize.toShort()).put(0).put(0x10).putInt(1) }
            position(size - 24)
            chunk(0x103, 16, 24).putInt(1).putInt(-1).putInt(-1).putInt(-1)
        }
    }

    /** ARSCLib allocates the size each attribute value claims, then steps back to the next attribute. */
    @Test
    fun `attribute values claiming far more than the element holds are malformed`() {
        assertFailsWith<MalformedResourceException> { ResChunkCheck.check(attributes(20_000, 0xffff), limits, "x") }
    }

    @Test
    fun `many attributes with the normal value size are accepted`() {
        ResChunkCheck.check(attributes(20_000, 8), limits, "x")
    }

    /** ARSCLib never starts the attributes before byte 20 of the element, whatever the element says. */
    @Test
    fun `attribute values are checked where an element with a small attribute start has them`() {
        assertFailsWith<MalformedResourceException> { ResChunkCheck.check(attributes(20_000, 0xffff, start = 0), limits, "x") }
    }

    /** [n] entries with 16-bit offsets that all share one entry: a plain one, or a bag with one value. */
    private fun sharedEntry(n: Int, bag: Boolean, valueSize: Int): ByteArray {
        val body = le(2 * n + 28) {
            position(2 * n)
            if (bag) {
                putShort(16).putShort(1).putInt(0).putInt(0).putInt(1).putInt(0)
            } else {
                putShort(8).putShort(0).putInt(0)
            }
            putShort(valueSize.toShort()).put(0).put(0x10).putInt(1)
        }
        return typeTable(2, n, 36 + 2 * n, body)
    }

    /** Optimised apps let many entries share one: sound sizes add nothing, however many share. */
    @Test
    fun `many entries that share one of the normal size are accepted`() {
        ResChunkCheck.checkTable(sharedEntry(30_000, bag = false, valueSize = 8), limits, "x")
    }

    /** ARSCLib allocates the size each value claims. */
    @Test
    fun `values that claim far more than the chunk holds are malformed`() {
        for (bag in listOf(false, true)) {
            ResChunkCheck.checkTable(sharedEntry(1, bag, valueSize = 8), limits, "x")
            assertFailsWith<MalformedResourceException> { ResChunkCheck.checkTable(sharedEntry(200, bag, valueSize = 0xffff), limits, "x") }
        }
    }
}
