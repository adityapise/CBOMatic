package dev.cbomatic.fixtures.android

import com.reandroid.arsc.chunk.TableBlock
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import com.reandroid.arsc.chunk.xml.ResXmlDocument
import com.reandroid.arsc.chunk.xml.ResXmlElement
import com.reandroid.arsc.value.ValueType
import dev.cbomatic.fixtures.ZipBuilder

/** Binary AXML and `resources.arsc` through ARSCLib (A.18). */
object AxmlBuilder {
    const val NAME = 0x01010003
    const val LABEL = 0x01010001
    const val ENABLED = 0x0101000e
    const val DEBUGGABLE = 0x0101000f
    const val CLEARTEXT = 0x010104ec
    const val NSC = 0x01010527
    const val IS_SPLIT_REQUIRED = 0x01010591
    const val VALUE = 0x01010024
    const val REQUIRED_SPLIT_TYPES = 0x0101064e
    const val SPLIT_TYPES = 0x0101064f

    class Apk(val zip: ZipBuilder, val ids: ResIds, val manifest: ByteArray, val arsc: ByteArray)

    /** The whole APK: manifest, table, NSC files, a DEX stub. */
    fun apk(spec: AppSpec): Apk {
        val table = TableBlock()
        val pkg = table.newPackage(0x7f, spec.packageName)
        val label = pkg.getOrCreate("", "string", "app_name").apply { setValueAsString(spec.label) }
        pkg.getOrCreate("", "string", "api_key_hint").setValueAsString("not-a-secret")
        val nscIds = spec.nsc.mapIndexed { i, c ->
            val q = if (c.qualifiers.isEmpty()) "" else "-${c.qualifiers}"
            pkg.getOrCreate(q, "xml", "network_security_config").apply { setValueAsString(spec.apkNscPaths[i]) }.resourceId
        }
        table.refreshFull()
        val ids = ResIds(label.resourceId, nscIds.firstOrNull())
        val manifest = manifest(spec, ids)
        val arsc = table.bytes
        val zip = ZipBuilder().add("AndroidManifest.xml", manifest).add("resources.arsc", arsc, ZipBuilder.STORED).add("classes.dex", "dex\n039\u0000".toByteArray())
        spec.nsc.forEachIndexed { i, c -> zip.add(spec.apkNscPaths[i], nscXml(c.cleartextPermitted)) }
        return Apk(zip, ids, manifest, arsc)
    }

    fun manifest(spec: AppSpec, ids: ResIds): ByteArray {
        val m = AndroidManifestBlock()
        m.packageName = spec.packageName
        m.setVersionCode(spec.versionCode)
        m.versionName = spec.versionName
        m.setMinSdkVersion(spec.minSdk)
        m.setTargetSdkVersion(spec.targetSdk)
        spec.split?.let { m.manifestElement.getOrCreateAttribute("split", 0).setValueAsString(it) }
        if (spec.isSplitRequired) m.manifestElement.getOrCreateAndroidAttribute("isSplitRequired", IS_SPLIT_REQUIRED).setValueAsBoolean(true)
        spec.requiredSplitTypes?.let { m.manifestElement.getOrCreateAndroidAttribute("requiredSplitTypes", REQUIRED_SPLIT_TYPES).setValueAsString(it) }
        spec.splitTypes?.let { m.manifestElement.getOrCreateAndroidAttribute("splitTypes", SPLIT_TYPES).setValueAsString(it) }
        spec.permissions.forEach { m.addUsesPermission(it) }
        val app = m.orCreateApplicationElement
        if (spec.playSplitsRequired) {
            app.newElement("meta-data").apply {
                createAndroidAttribute("name", NAME).setValueAsString("com.android.vending.splits.required")
                createAndroidAttribute("value", VALUE).setValueAsBoolean(true)
            }
        }
        app.getOrCreateAndroidAttribute("name", NAME).setValueAsString(spec.applicationClass)
        app.getOrCreateAndroidAttribute("label", LABEL).apply { setValueType(ValueType.REFERENCE); data = ids.labelId }
        if (spec.debuggable) app.getOrCreateAndroidAttribute("debuggable", DEBUGGABLE).setValueAsBoolean(true)
        spec.usesCleartextTraffic?.let { app.getOrCreateAndroidAttribute("usesCleartextTraffic", CLEARTEXT).setValueAsBoolean(it) }
        ids.nscId?.let { id -> app.getOrCreateAndroidAttribute("networkSecurityConfig", NSC).apply { setValueType(ValueType.REFERENCE); data = id } }
        component(app, "activity", spec.launcher).also { a ->
            val f = a.newElement("intent-filter")
            f.newElement("action").createAndroidAttribute("name", NAME).setValueAsString("android.intent.action.MAIN")
            f.newElement("category").createAndroidAttribute("name", NAME).setValueAsString("android.intent.category.LAUNCHER")
        }
        spec.activities.forEach { component(app, "activity", it) }
        spec.services.forEach { component(app, "service", it) }
        spec.receivers.forEach { component(app, "receiver", it).createAndroidAttribute("enabled", ENABLED).setValueAsBoolean(false) }
        m.refreshFull()
        return m.bytes
    }

    /** [axml] whose first string pool claims [claim] strings; all other bytes stay as they are (§10 #3). */
    fun claimPoolStrings(axml: ByteArray, claim: UInt): ByteArray {
        val pool = 8 // the string pool follows the 8-byte XML file header
        check(axml[pool].toInt() == 1 && axml[pool + 1].toInt() == 0) { "no string pool behind the file header" }
        return axml.copyOf().also { b -> for (i in 0 until 4) b[pool + 8 + i] = (claim shr (8 * i)).toByte() }
    }

    /** [axml] with a UTF-16 string pool whose first string claims 0x0fff0000 characters (512 MB). */
    fun claimStringLength(axml: ByteArray): ByteArray {
        val pool = 8
        check(axml[pool].toInt() == 1 && axml[pool + 1].toInt() == 0) { "no string pool behind the file header" }
        return axml.copyOf().also { b ->
            b[pool + 17] = 0 // the UTF-8 flag is 0x100
            val first = pool + u32(b, pool + 20) + u32(b, pool + 28)
            byteArrayOf(-1, 0x8f.toByte(), 0, 0).copyInto(b, first)
        }
    }

    /** [axml] whose string data starts at 2^32 - 1, which is one byte before the pool in 32-bit arithmetic. */
    fun wrapStringStart(axml: ByteArray): ByteArray = axml.copyOf().also { b -> b.fill(-1, 28, 32) }

    /** [axml] whose first element claims 65 535 attributes of 65 535 bytes each (4 GB). */
    fun claimAttributeSize(axml: ByteArray): ByteArray {
        var chunk = 8
        while (axml[chunk].toInt() != 2 || axml[chunk + 1].toInt() != 1) chunk += u32(axml, chunk + 4)
        // The attribute size and count are 10 and 12 bytes behind the 16-byte node header.
        return axml.copyOf().also { b -> b.fill(-1, chunk + 26, chunk + 30) }
    }

    /** [arsc] whose entries with a string value have a name index outside the name pool. */
    fun badEntryNames(arsc: ByteArray): ByteArray {
        // ResTable_entry: size 8, flags 0, name index; then Res_value: size 8, type 3 (string).
        val hits = (0..arsc.size - 12).filter { u32(arsc, it) == 8 && u32(arsc, it + 8) == 0x03000008 }
        check(hits.isNotEmpty()) { "no string entry in the table" }
        return arsc.copyOf().also { b -> hits.forEach { b.fill(0x7f, it + 4, it + 7) } }
    }

    /** [arsc] whose first entry is a bag with [flags] (complex, compact) that claims 0x08000003 values. */
    fun claimBagValues(arsc: ByteArray, flags: Int = 0x9): ByteArray {
        val entry = (0..arsc.size - 16).first { u32(arsc, it) == 8 && u32(arsc, it + 8) == 0x03000008 }
        return arsc.copyOf().also { b ->
            b[entry + 2] = flags.toByte()
            byteArrayOf(3, 0, 0, 8).copyInto(b, entry + 12)
        }
    }

    /** [arsc] whose last entry is a bag that starts 15 bytes before the end of the file. */
    fun cutBag(arsc: ByteArray): ByteArray = arsc.copyOf().also { b ->
        val entry = b.size - 16
        check(u32(b, entry) == 8 && u32(b, entry - 4) == 0) { "the table does not end with one plain entry" }
        b[entry - 4] = 1
        b[entry + 3] = 1
        b[b.size - 1] = 0x69
    }

    /** [arsc] whose type chunks claim a `ResTable_config` of 0x1f000000 bytes (520 MB). */
    fun claimConfigSize(arsc: ByteArray): ByteArray {
        // ResTable_type: type 0x201, header size 84; the config starts at byte 20 with its size.
        val hits = (0..arsc.size - 84).filter { u32(arsc, it) == 0x00540201 }
        check(hits.isNotEmpty()) { "no type chunk in the table" }
        return arsc.copyOf().also { b -> hits.forEach { b[it + 23] = 0x1f } }
    }

    private fun u32(b: ByteArray, p: Int): Int = (0 until 4).sumOf { (b[p + it].toInt() and 0xff) shl (8 * it) }

    private fun component(app: ResXmlElement, tag: String, name: String): ResXmlElement =
        app.newElement(tag).also { it.createAndroidAttribute("name", NAME).setValueAsString(name) }

    /** `<network-security-config><base-config cleartextTrafficPermitted=…/></network-security-config>` as AXML. */
    fun nscXml(cleartext: Boolean): ByteArray {
        val doc = ResXmlDocument()
        val root = doc.newElement("network-security-config")
        root.newElement("base-config").getOrCreateAttribute("cleartextTrafficPermitted", 0).setValueAsBoolean(cleartext)
        doc.refreshFull()
        return doc.bytes
    }
}
