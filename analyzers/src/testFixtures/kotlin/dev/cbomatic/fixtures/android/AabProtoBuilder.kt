package dev.cbomatic.fixtures.android

import com.android.aapt.ConfigurationOuterClass.Configuration
import com.android.aapt.Resources
import com.android.aapt.Resources.XmlAttribute
import com.android.aapt.Resources.XmlElement
import com.android.aapt.Resources.XmlNode
import dev.cbomatic.fixtures.PbBuilder
import dev.cbomatic.fixtures.ZipBuilder

/** An AAB with one `base/` module in aapt2 protobuf form (A.18, PbBuilder family). */
object AabProtoBuilder {
    private const val ANDROID = "http://schemas.android.com/apk/res/android"

    /** [reverse] writes every element's attributes in reverse order (canonical hash test). */
    fun aab(spec: AppSpec, ids: ResIds, reverse: Boolean = false): ZipBuilder {
        val z = ZipBuilder().add("BundleConfig.pb", PbBuilder.bundleConfig())
            .add("base/manifest/AndroidManifest.xml", manifest(spec, ids, reverse).toByteArray())
            .add("base/resources.pb", table(spec, ids).toByteArray())
            .add("base/dex/classes.dex", "dex\n039\u0000".toByteArray())
        spec.nsc.forEach { c -> z.add("base/" + aabNscPath(c), nscXml(c.cleartextPermitted).toByteArray()) }
        return z
    }

    fun aabNscPath(c: NscConfig): String = if (c.qualifiers.isEmpty()) "res/xml/network_security_config.xml" else "res/xml-${c.qualifiers}/network_security_config.xml"

    private fun str(name: String, value: String, id: Int = 0): XmlAttribute =
        XmlAttribute.newBuilder().setName(name).setValue(value).setResourceId(id).apply { if (id != 0) namespaceUri = ANDROID }.build()

    private fun int(name: String, value: Int, id: Int): XmlAttribute = XmlAttribute.newBuilder().setName(name).setNamespaceUri(ANDROID).setResourceId(id)
        .setValue(value.toString()).setCompiledItem(Resources.Item.newBuilder().setPrim(Resources.Primitive.newBuilder().setIntDecimalValue(value))).build()

    private fun bool(name: String, value: Boolean, id: Int): XmlAttribute = XmlAttribute.newBuilder().setName(name).setResourceId(id)
        .apply { if (id != 0) namespaceUri = ANDROID }
        .setValue(value.toString()).setCompiledItem(Resources.Item.newBuilder().setPrim(Resources.Primitive.newBuilder().setBooleanValue(value))).build()

    private fun ref(name: String, refId: Int, id: Int): XmlAttribute = XmlAttribute.newBuilder().setName(name).setNamespaceUri(ANDROID).setResourceId(id)
        .setValue("@0x%08x".format(refId)).setCompiledItem(Resources.Item.newBuilder().setRef(Resources.Reference.newBuilder().setId(refId))).build()

    private fun el(name: String, attrs: List<XmlAttribute>, kids: List<XmlNode> = emptyList(), reverse: Boolean): XmlNode =
        XmlNode.newBuilder().setElement(XmlElement.newBuilder().setName(name).addAllAttribute(if (reverse) attrs.reversed() else attrs).addAllChild(kids)).build()

    fun manifest(spec: AppSpec, ids: ResIds, reverse: Boolean = false): XmlNode {
        val r = reverse
        val name = { v: String -> str("name", v, AxmlBuilder.NAME) }
        val kids = mutableListOf<XmlNode>()
        kids += el("uses-sdk", listOf(int("minSdkVersion", spec.minSdk, 0x0101020c), int("targetSdkVersion", spec.targetSdk, 0x01010270)), reverse = r)
        spec.permissions.forEach { kids += el("uses-permission", listOf(name(it)), reverse = r) }
        val appAttrs = mutableListOf(name(spec.applicationClass), ref("label", ids.labelId, AxmlBuilder.LABEL))
        if (spec.debuggable) appAttrs += bool("debuggable", true, AxmlBuilder.DEBUGGABLE)
        spec.usesCleartextTraffic?.let { appAttrs += bool("usesCleartextTraffic", it, AxmlBuilder.CLEARTEXT) }
        ids.nscId?.let { appAttrs += ref("networkSecurityConfig", it, AxmlBuilder.NSC) }
        val comps = mutableListOf<XmlNode>()
        val filter = el("intent-filter", emptyList(), listOf(
            el("action", listOf(name("android.intent.action.MAIN")), reverse = r),
            el("category", listOf(name("android.intent.category.LAUNCHER")), reverse = r),
        ), r)
        comps += el("activity", listOf(name(spec.launcher)), listOf(filter), r)
        spec.activities.forEach { comps += el("activity", listOf(name(it)), reverse = r) }
        spec.services.forEach { comps += el("service", listOf(name(it)), reverse = r) }
        spec.receivers.forEach { comps += el("receiver", listOf(name(it), bool("enabled", false, AxmlBuilder.ENABLED)), reverse = r) }
        kids += el("application", appAttrs, comps, r)
        val rootAttrs = mutableListOf(str("package", spec.packageName), int("versionCode", spec.versionCode, 0x0101021b), str("versionName", spec.versionName, 0x0101021c))
        spec.split?.let { rootAttrs += str("split", it) }
        if (spec.isSplitRequired) rootAttrs += bool("isSplitRequired", true, AxmlBuilder.IS_SPLIT_REQUIRED)
        return el("manifest", rootAttrs, kids, r)
    }

    fun table(spec: AppSpec, ids: ResIds): Resources.ResourceTable {
        fun typeOf(id: Int) = (id ushr 16) and 0xff
        fun entryOf(id: Int) = id and 0xffff
        val strings = Resources.Type.newBuilder().setTypeId(Resources.TypeId.newBuilder().setId(typeOf(ids.labelId))).setName("string")
            .addEntry(Resources.Entry.newBuilder().setEntryId(Resources.EntryId.newBuilder().setId(entryOf(ids.labelId))).setName("app_name")
                .addConfigValue(Resources.ConfigValue.newBuilder().setConfig(Configuration.getDefaultInstance())
                    .setValue(Resources.Value.newBuilder().setItem(Resources.Item.newBuilder().setStr(Resources.String.newBuilder().setValue(spec.label))))))
        val pkg = Resources.Package.newBuilder().setPackageId(Resources.PackageId.newBuilder().setId(0x7f)).setPackageName(spec.packageName).addType(strings)
        ids.nscId?.let { id ->
            val e = Resources.Entry.newBuilder().setEntryId(Resources.EntryId.newBuilder().setId(entryOf(id))).setName("network_security_config")
            spec.nsc.forEach { c ->
                val cfg = Configuration.newBuilder().apply {
                    for (q in c.qualifiers.split('-').filter { it.isNotEmpty() }) {
                        when {
                            q == "night" -> uiModeNight = Configuration.UiModeNight.UI_MODE_NIGHT_NIGHT
                            q.startsWith("v") -> sdkVersion = q.removePrefix("v").toInt()
                            else -> error("fixture qualifier $q")
                        }
                    }
                }.build()
                e.addConfigValue(Resources.ConfigValue.newBuilder().setConfig(cfg)
                    .setValue(Resources.Value.newBuilder().setItem(Resources.Item.newBuilder().setFile(Resources.FileReference.newBuilder().setPath(aabNscPath(c))))))
            }
            pkg.addType(Resources.Type.newBuilder().setTypeId(Resources.TypeId.newBuilder().setId(typeOf(id))).setName("xml").addEntry(e))
        }
        return Resources.ResourceTable.newBuilder().addPackage(pkg).build()
    }

    fun nscXml(cleartext: Boolean): XmlNode = el("network-security-config", emptyList(), listOf(
        el("base-config", listOf(bool("cleartextTrafficPermitted", cleartext, 0)), reverse = false),
    ), false)
}
