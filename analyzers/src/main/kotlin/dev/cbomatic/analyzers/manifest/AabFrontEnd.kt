package dev.cbomatic.analyzers.manifest

import com.android.aapt.ConfigurationOuterClass.Configuration
import com.android.aapt.Resources
import com.android.aapt.Resources.XmlNode
import com.google.protobuf.CodedInputStream
import com.google.protobuf.InvalidProtocolBufferException
import java.io.IOException

/**
 * AAB module front end (§5.3): `manifest/AndroidManifest.xml`, `resources.pb` and `res/` XML as aapt2 protobuf,
 * parsed with the generated classes. Each file is counted by [PbMessageCount] before parsing ([onMessages]
 * receives the count for `checkpoint()`), and parsed with recursion limit 64.
 */
public class AabFrontEnd(
    private val read: (String) -> ByteArray?,
    private val maxPbMessages: Long,
    private val onMessages: (Long) -> Unit,
) {
    public fun load(manifestPath: String = "manifest/AndroidManifest.xml", tablePath: String = "resources.pb"): LoadedManifest {
        val root = xml(manifestPath, checkNotNull(read(manifestPath)) { "no manifest" })
        return readWithTable(root, manifestPath, tablePath, { table(tablePath) }, PbTable::stringValue)
    }

    private fun table(path: String): PbTable? {
        val b = try {
            read(path)
        } catch (_: IOException) {
            throw MalformedResourceException(path, "not readable")
        } ?: return null
        val proto = parse(path, b) { Resources.ResourceTable.parseFrom(it) }
        return try {
            PbTable(proto) { p -> read(p)?.let { xml(p, it) } }
        } catch (_: RuntimeException) {
            throw MalformedResourceException(path, "not readable")
        }
    }

    private fun xml(path: String, b: ByteArray): XmlElement {
        val node = parse(path, b) { XmlNode.parseFrom(it) }
        return PbXmlConvert.element(node, path) ?: throw MalformedResourceException(path, "no root element")
    }

    private fun <T> parse(path: String, b: ByteArray, parser: (CodedInputStream) -> T): T {
        onMessages(PbMessageCount.count(b, maxPbMessages, path))
        return try {
            parser(CodedInputStream.newInstance(b).apply { setRecursionLimit(PbMessageCount.RECURSION_LIMIT) })
        } catch (e: InvalidProtocolBufferException) {
            throw MalformedResourceException(path, "protobuf")
        }
    }
}

internal object PbXmlConvert {
    fun element(n: XmlNode, path: String): XmlElement? {
        if (!n.hasElement()) return null
        val e = n.element
        val attrs = e.attributeList.map { a ->
            val v = if (a.hasCompiledItem()) {
                val item = a.compiledItem
                when {
                    // The name only where it is all there is: a reference that aapt2 did not link.
                    item.hasRef() -> AttrValue.Ref(item.ref.id, if (item.ref.id == 0) item.ref.name else "")
                    item.hasPrim() -> prim(item.prim, a.value)
                    else -> AttrValue.Str(a.value)
                }
            } else {
                AttrValue.Str(a.value)
            }
            XmlAttr(a.name, a.resourceId, v)
        }
        val kids = e.childList.mapNotNull { element(it, path) }
        val text = e.childList.filter { !it.hasElement() }.joinToString("") { it.text }.trim()
        return XmlElement(e.name, attrs, kids, text)
    }

    private fun prim(p: Resources.Primitive, raw: String): AttrValue = when {
        p.hasBooleanValue() -> AttrValue.Bool(p.booleanValue)
        p.hasIntDecimalValue() -> AttrValue.IntValue(p.intDecimalValue.toLong())
        p.hasIntHexadecimalValue() -> AttrValue.IntValue(p.intHexadecimalValue.toLong() and 0xffffffffL)
        else -> AttrValue.Other(raw)
    }
}

internal class PbTable(t: Resources.ResourceTable, private val readXml: (String) -> XmlElement?) : ResourceTable {
    private class Item(val ref: ResRef, val entry: Resources.Entry)

    private val items: Map<Int, Item> = buildMap {
        for (p in t.packageList) for (ty in p.typeList) for (e in ty.entryList) {
            val id = (p.packageId.id shl 24) or (ty.typeId.id shl 16) or e.entryId.id
            put(id, Item(ResRef(id, ty.name, e.name), e))
        }
    }

    override fun name(id: Int): ResRef? = items[id]?.ref

    private fun configs(id: Int): List<Pair<String, Resources.Item>> = items[id]?.entry?.configValueList.orEmpty()
        .filter { it.value.hasItem() }
        .map { Qualifiers.fromProto(it.config ?: Configuration.getDefaultInstance()) to it.value.item }
        .sortedWith(compareBy(ResourceTable.CONFIG_ORDER) { it.first })

    fun stringValue(id: Int): String? = configs(id).firstOrNull { it.second.hasStr() }?.second?.str?.value

    override fun boolValue(id: Int): Boolean? =
        configs(id).map { (_, item) -> item.takeIf { it.hasPrim() && it.prim.hasBooleanValue() }?.prim?.booleanValue }.distinct().singleOrNull()

    override fun resolveFile(ref: ResRef): List<ResolvedFile> =
        configs(ref.id).filter { it.second.hasFile() }.map { ResolvedFile(it.first, it.second.file.path) }.distinct()

    override fun hasOtherThanFiles(ref: ResRef): Boolean = configs(ref.id).any { !it.second.hasFile() }

    override fun resolveXml(ref: ResRef): List<ResolvedXml> =
        resolveFile(ref).mapNotNull { f -> readXml(f.path)?.let { ResolvedXml(f.qualifiers, f.path, it) } }

    override fun strings(): Sequence<Pair<String, String>> = items.values.asSequence().filter { it.ref.type == "string" }
        .sortedBy { it.ref.name }
        .mapNotNull { i -> configs(i.ref.id).firstOrNull { it.first.isEmpty() && it.second.hasStr() }?.let { i.ref.name to it.second.str.value } }

    override fun poolStrings(): Sequence<String> = items.values.asSequence().sortedBy { it.ref.id }
        .flatMap { i -> i.entry.configValueList.asSequence().filter { it.value.hasItem() && it.value.item.hasStr() }.map { it.value.item.str.value } }

    override fun xmlResources(): List<ResRef> = items.values.map { it.ref }.filter { it.type == "xml" }.sortedBy { it.name }
}
