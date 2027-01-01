package dev.cbomatic.analyzers.manifest

import com.reandroid.arsc.chunk.TableBlock
import com.reandroid.arsc.chunk.xml.ResXmlDocument
import com.reandroid.arsc.chunk.xml.ResXmlElement
import com.reandroid.arsc.value.ValueType
import dev.cbomatic.api.Limits
import java.io.ByteArrayInputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Result of one front end for one container. [tableFailure] says why a resource table that is there was not used
 * ([ParseLimitException] or [MalformedResourceException]); the manifest is then read without it.
 */
public class LoadedManifest(public val model: ManifestData, public val resources: ResourceTable?, public val tableFailure: RuntimeException? = null)

/**
 * Reads the manifest [root] with the table [open] gives. A table that is refused, when it is opened or while the
 * manifest looks something up in it, costs only those values (C21). A refused manifest stays refused.
 */
internal fun <T : ResourceTable> readWithTable(root: XmlElement, entry: String, tableEntry: String, open: () -> T?, stringValue: T.(Int) -> String?): LoadedManifest {
    var failure: RuntimeException? = null
    try {
        val table = open()
        if (table != null) return LoadedManifest(ManifestReader.read(root, entry, table) { table.stringValue(it) }, table)
    } catch (e: ParseLimitException) {
        if (e.entry != tableEntry) throw e
        failure = e
    } catch (e: MalformedResourceException) {
        if (e.entry != tableEntry) throw e
        failure = e
    }
    return LoadedManifest(ManifestReader.read(root, entry, null) { null }, null, failure)
}

/**
 * APK / `.apks` split front end (§5.3): binary AXML and `resources.arsc` through ARSCLib. Every file is checked by
 * [ResChunkCheck] before ARSCLib reads it. [read] returns a container-relative entry, or null if it is absent. Bad input
 * gives [MalformedResourceException] or [ParseLimitException] only, here and in the lazy reads of the resource table.
 */
public class ApkFrontEnd(private val read: (String) -> ByteArray?, private val limits: Limits) {
    public fun load(manifestPath: String = "AndroidManifest.xml", arscPath: String = "resources.arsc"): LoadedManifest {
        val root = axml(manifestPath, checkNotNull(read(manifestPath)) { "no manifest" })
        return readWithTable(root, manifestPath, arscPath, { table(arscPath) }, ArscTable::stringValue)
    }

    private fun table(path: String): ArscTable? {
        val b = try {
            read(path)
        } catch (_: IOException) {
            throw MalformedResourceException(path, "not readable")
        } ?: return null
        val table = ownTable(b)
        ResChunkCheck.checkTable(table, limits, path)
        return ArscTable(arsc(path) { TableBlock.load(ByteArrayInputStream(table)) }, path) { p -> read(p)?.let { axml(p, it) } }
    }

    /**
     * The bytes of the table chunk itself. ARSCLib ignores its size and reads on to the end of the file, also from spare
     * bytes at its end, into what the check took for something else: a second pool, on which it loops. Android reads
     * nothing behind the table. A size the file cannot hold is left to the check.
     */
    private fun ownTable(b: ByteArray): ByteArray {
        if (b.size < 8) return b
        val size = ByteBuffer.wrap(b, 4, 4).order(ByteOrder.LITTLE_ENDIAN).int
        return if (size in 8 until b.size) b.copyOf(size) else b
    }

    private fun axml(path: String, b: ByteArray): XmlElement {
        ResChunkCheck.check(b, limits, path)
        return arsc(path) {
            val doc = ResXmlDocument()
            doc.readBytes(ByteArrayInputStream(b))
            val root: ResXmlElement = doc.documentElement ?: throw MalformedResourceException(path, "no root element")
            AxmlConvert.element(root, path, 0)
        }
    }
}

/** Runs an ARSCLib call on [entry]: it throws [IOException] and unchecked exceptions on bad bytes. */
private inline fun <T> arsc(entry: String, block: () -> T): T = try {
    block()
} catch (e: MalformedResourceException) {
    throw e
} catch (_: RuntimeException) {
    throw MalformedResourceException(entry, "not readable")
} catch (_: IOException) {
    throw MalformedResourceException(entry, "not readable")
}

internal object AxmlConvert {
    const val MAX_DEPTH = 256

    fun element(e: ResXmlElement, path: String, depth: Int): XmlElement {
        if (depth > MAX_DEPTH) throw MalformedResourceException(path, "XML nesting")
        val attrs = (0 until e.attributeCount).map { i ->
            val a = e.getAttributeAt(i)
            val v = when (a.valueType) {
                ValueType.STRING -> AttrValue.Str(a.valueAsString.orEmpty())
                ValueType.DEC, ValueType.HEX -> AttrValue.IntValue(a.data.toLong())
                ValueType.BOOLEAN -> AttrValue.Bool(a.data != 0)
                ValueType.REFERENCE, ValueType.DYNAMIC_REFERENCE -> AttrValue.Ref(a.data)
                else -> AttrValue.Other(a.valueAsString ?: a.data.toString())
            }
            XmlAttr(a.getName(false).orEmpty().substringAfter(':'), maxOf(a.nameId, 0), v)
        }
        val kids = e.elements.asSequence().map { element(it, path, depth + 1) }.toList()
        val text = e.texts.asSequence().mapNotNull { it.text }.joinToString("").trim()
        return XmlElement(e.getName(false).orEmpty().substringAfter(':'), attrs, kids, text)
    }
}

internal class ArscTable(private val t: TableBlock, private val path: String, private val readXml: (String) -> XmlElement?) : ResourceTable {
    override fun name(id: Int): ResRef? = arsc(path) { t.getEntries(id).asSequence().firstOrNull()?.let { ref(id, it.typeName, it.name) } }

    /** ARSCLib's names are null when their index is outside the name pool; such an entry has no reference. */
    private fun ref(id: Int, type: String?, name: String?): ResRef? = if (type == null || name == null) null else ResRef(id, type, name)

    fun stringValue(id: Int): String? = arsc(path) {
        t.getEntries(id).asSequence()
            .filter { it.resValue?.valueType == ValueType.STRING }
            .sortedWith(compareBy(ResourceTable.CONFIG_ORDER) { Qualifiers.fromArsc(it.resConfig?.qualifiers) })
            .firstOrNull()?.resValue?.valueAsString
    }

    override fun boolValue(id: Int): Boolean? = arsc(path) {
        t.getEntries(id).asSequence().map { e -> e.resValue?.takeIf { it.valueType == ValueType.BOOLEAN }?.let { it.data != 0 } }
            .distinct().toList().singleOrNull()
    }

    override fun resolveFile(ref: ResRef): List<ResolvedFile> = arsc(path) {
        t.getEntries(ref.id).asSequence().mapNotNull { e ->
            val v = e.resValue ?: return@mapNotNull null
            if (v.valueType != ValueType.STRING) return@mapNotNull null
            ResolvedFile(Qualifiers.fromArsc(e.resConfig?.qualifiers), v.valueAsString ?: return@mapNotNull null)
        }.distinct().sortedWith(compareBy(ResourceTable.CONFIG_ORDER) { it.qualifiers }).toList()
    }

    override fun hasOtherThanFiles(ref: ResRef): Boolean = arsc(path) {
        t.getEntries(ref.id).asSequence().mapNotNull { it.resValue }.any { it.valueType != ValueType.STRING }
    }

    override fun resolveXml(ref: ResRef): List<ResolvedXml> =
        resolveFile(ref).mapNotNull { f -> readXml(f.path)?.let { ResolvedXml(f.qualifiers, f.path, it) } }

    override fun strings(): Sequence<Pair<String, String>> = guarded {
        t.listPackages().asSequence().flatMap { p ->
            p.getResources("string").asSequence().mapNotNull { re ->
                val e = re.iterator().asSequence().firstOrNull { Qualifiers.fromArsc(it.resConfig?.qualifiers).isEmpty() }
                val v = e?.resValue?.takeIf { it.valueType == ValueType.STRING }?.valueAsString ?: return@mapNotNull null
                (re.name ?: return@mapNotNull null) to v
            }
        }
    }

    override fun poolStrings(): Sequence<String> = guarded { t.tableStringPool.strings.asSequence().filterNotNull() }

    override fun xmlResources(): List<ResRef> = arsc(path) {
        t.listPackages().asSequence().flatMap { p ->
            p.getResources("xml").asSequence().mapNotNull { ref(it.resourceId, "xml", it.name) }
        }.distinct().sortedBy { it.name }.toList()
    }

    /** A lazy sequence whose ARSCLib calls run inside [arsc]: the table is decoded while it is read. */
    private fun <T : Any> guarded(source: () -> Sequence<T>): Sequence<T> = Sequence {
        val items = arsc(path) { source().iterator() }
        object : Iterator<T> {
            override fun hasNext(): Boolean = arsc(path) { items.hasNext() }

            override fun next(): T = if (hasNext()) arsc(path) { items.next() } else throw NoSuchElementException()
        }
    }
}
