package dev.cbomatic.analyzers.tls

import com.android.aapt.Resources
import com.reandroid.arsc.chunk.TableBlock
import dev.cbomatic.analyzers.manifest.AndroidAttr
import dev.cbomatic.analyzers.manifest.AttrValue
import dev.cbomatic.analyzers.manifest.ManifestData
import dev.cbomatic.analyzers.manifest.ManifestReader
import dev.cbomatic.analyzers.manifest.ManifestTestSupport
import dev.cbomatic.analyzers.manifest.ResRef
import dev.cbomatic.analyzers.manifest.ResolvedXml
import dev.cbomatic.analyzers.manifest.ResourceTable
import dev.cbomatic.analyzers.manifest.TableFixtures
import dev.cbomatic.analyzers.manifest.XmlAttr
import dev.cbomatic.analyzers.manifest.XmlElement
import dev.cbomatic.analyzers.tls.TlsTestSupport.el
import dev.cbomatic.analyzers.tls.TlsTestSupport.manifests
import dev.cbomatic.analyzers.tls.TlsTestSupport.run
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.ProtocolConfigFound
import dev.cbomatic.fixtures.android.AppSpec
import dev.cbomatic.fixtures.android.MapArtifactView
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The network settings the manifest names or sets: what was not read gives no statement and is named. */
class NscSettingsTest {
    private val table = TlsTestSupport.FakeTable(emptyMap())

    /** An app of targetSdk 34 that may use the network, with [attr] on `<application>`. */
    private fun read(attr: XmlAttr, table: ResourceTable?): ManifestData {
        val permission = XmlAttr("name", AndroidAttr.NAME, AttrValue.Str(NscFindings.INTERNET))
        val sdk = listOf(
            XmlAttr("minSdkVersion", AndroidAttr.MIN_SDK, AttrValue.IntValue(24)),
            XmlAttr("targetSdkVersion", AndroidAttr.TARGET_SDK, AttrValue.IntValue(34)),
        )
        val root = el("manifest", el("uses-sdk", attrs = sdk), el("uses-permission", attrs = listOf(permission)), el("application", attrs = listOf(attr)))
        return ManifestReader.read(root, "AndroidManifest.xml", table) { null }
    }

    private fun cleartext(v: AttrValue) = XmlAttr("usesCleartextTraffic", AndroidAttr.USES_CLEARTEXT, v)

    private fun nsc(v: AttrValue) = XmlAttr("networkSecurityConfig", AndroidAttr.NETWORK_SECURITY_CONFIG, v)

    private fun protocols(r: TlsTestSupport.Run) = r.result.findings.filterIsInstance<ProtocolConfigFound>()

    /** No finding of any configuration, one FAILED diagnostic on the manifest and a signal with the reason. */
    private fun assertOnlyNamed(r: TlsTestSupport.Run, code: String) {
        assertEquals(emptyList(), r.result.findings)
        val d = r.result.diagnostics.single()
        assertEquals(Triple(code, DiagnosticStatus.FAILED, listOf("AndroidManifest.xml")), Triple(d.code, d.status, d.affectedFiles))
        assertSignal(r, code)
    }

    private fun assertSignal(r: TlsTestSupport.Run, code: String) {
        val s = r.result.coverageSignals.single { it.code == code }
        assertEquals(CoverageLevel.REDUCED to listOf("AndroidManifest.xml"), s.affects to s.entries)
        assertTrue(s.detail.isNotEmpty())
    }

    @Test
    fun `a reference that opens another kind of XML file counts as not read`() {
        val r = run(manifests(TlsTestSupport.model(), TlsTestSupport.table("" to el("paths"))))
        assertOnlyNamed(r, "NSC-NOT-READ")
        assertTrue(r.ctx.logged.any { it.startsWith("NSC-NOT-NSC ") }, r.ctx.logged.toString())
    }

    @Test
    fun `one configuration of another kind is named beside the read one`() {
        val t = TlsTestSupport.table("" to TlsTestSupport.nsc(), "v24" to el("paths"))
        val r = run(manifests(TlsTestSupport.model(), t))
        assertEquals(1, protocols(r).size)
        assertEquals("NSC-NOT-READ", r.result.diagnostics.single().code)
    }

    @Test
    fun `networkSecurityConfig @null is no file`() {
        val model = read(nsc(AttrValue.Ref(0)), table)
        assertNull(model.networkSecurityConfig)
        val r = run(manifests(model, table))
        assertEquals(1, protocols(r).size)
        assertEquals(emptyList(), r.result.diagnostics)
    }

    @Test
    fun `AAB - a reference without an ID but with a name is a file that was not read`() {
        fun view(name: String): MapArtifactView {
            val base = ManifestTestSupport.aab(AppSpec(nsc = emptyList()))
            val files = base.entries().filter { it.container == "base/" }.associate { it.path to base.bytes(it, Long.MAX_VALUE) }
            val path = "manifest/AndroidManifest.xml"
            val node = Resources.XmlNode.parseFrom(files.getValue(path))
            val root = node.element.toBuilder()
            val i = root.childList.indexOfFirst { it.element.name == "application" }
            val app = root.getChild(i).element.toBuilder().addAttribute(
                Resources.XmlAttribute.newBuilder().setName("networkSecurityConfig").setResourceId(AndroidAttr.NETWORK_SECURITY_CONFIG)
                    .setCompiledItem(Resources.Item.newBuilder().setRef(Resources.Reference.newBuilder().setName(name))),
            )
            root.setChild(i, Resources.XmlNode.newBuilder().setElement(app))
            val changed = node.toBuilder().setElement(root).build()
            return MapArtifactView(InputKind.AAB, mapOf("base/" to files + (path to changed.toByteArray())))
        }
        assertNull(ManifestTestSupport.run(view("")).set.baseFacts!!.model.networkSecurityConfig)
        assertEquals("nsc", ManifestTestSupport.run(view("xml/nsc")).set.baseFacts!!.model.networkSecurityConfig?.name)
    }

    @Test
    fun `usesCleartextTraffic from a resource that cannot be read gives no default finding`() {
        for (t in listOf(table, null)) {
            val model = read(cleartext(AttrValue.Ref(0x7f050000)), t)
            assertOnlyNamed(run(manifests(model, t)), "NSC-CLEARTEXT-UNRESOLVED")
        }
    }

    @Test
    fun `usesCleartextTraffic from a resource the table has is used`() {
        val t = object : ResourceTable by table {
            override fun boolValue(id: Int): Boolean = true
        }
        val r = run(manifests(read(cleartext(AttrValue.Ref(0x7f050000)), t), t))
        assertEquals(listOf(true), protocols(r).map { it.cleartextPermitted })
        assertEquals(emptyList(), r.result.diagnostics)
    }

    @Test
    fun `APK and AAB - a bool resource is read, and configurations that differ are not one value`() {
        fun apk(vararg values: Pair<String, Boolean>): Boolean? {
            val block = TableBlock()
            val pkg = block.newPackage(0x7f, "com.example.bank")
            val ids = values.map { (q, v) -> pkg.getOrCreate(q, "bool", "clear").apply { setValueAsBoolean(v) }.resourceId }
            block.refreshFull()
            return TableFixtures.arsc(block).boolValue(ids.first())
        }
        fun aab(vararg values: Boolean): Boolean? {
            val entry = Resources.Entry.newBuilder().setName("clear").setEntryId(Resources.EntryId.newBuilder().setId(0))
            values.forEachIndexed { i, v ->
                val config = com.android.aapt.ConfigurationOuterClass.Configuration.newBuilder().setSdkVersion(if (i == 0) 0 else 28)
                val item = Resources.Item.newBuilder().setPrim(Resources.Primitive.newBuilder().setBooleanValue(v))
                entry.addConfigValue(Resources.ConfigValue.newBuilder().setConfig(config).setValue(Resources.Value.newBuilder().setItem(item)))
            }
            val type = Resources.Type.newBuilder().setName("bool").setTypeId(Resources.TypeId.newBuilder().setId(1)).addEntry(entry)
            val pkg = Resources.Package.newBuilder().setPackageId(Resources.PackageId.newBuilder().setId(0x7f)).addType(type)
            return TableFixtures.pb(Resources.ResourceTable.newBuilder().addPackage(pkg).build()).boolValue(0x7f010000)
        }
        assertEquals(listOf(true, false, true, null), listOf(apk("" to true), apk("" to false), apk("" to true, "v28" to true), apk("" to true, "v28" to false)))
        assertEquals(listOf(true, false, true, null), listOf(aab(true), aab(false), aab(true, true), aab(true, false)))
    }

    @Test
    fun `a configuration that is an alias is named, and no other file is called unused`() {
        val other = ResRef(0x7f990000, "xml", "other")
        fun table(alias: Boolean, vararg own: ResolvedXml): ResourceTable {
            val trees = mapOf(TlsTestSupport.NSC_REF.id to own.toList(), other.id to listOf(ResolvedXml("", "res/xml/other.xml", TlsTestSupport.nsc())))
            val fake = TlsTestSupport.FakeTable(trees, names = mapOf(other.id to other))
            return object : ResourceTable by fake {
                override fun hasOtherThanFiles(ref: ResRef): Boolean = alias && ref == TlsTestSupport.NSC_REF
            }
        }
        val own = ResolvedXml("", "res/xml/nsc.xml", TlsTestSupport.nsc())
        fun unused(r: TlsTestSupport.Run) = r.result.findings.count { it is InputFact && it.code == NscFindings.NSC_UNUSED }

        val part = run(manifests(TlsTestSupport.model(), table(true, own)))
        assertEquals(1, protocols(part).size)
        assertEquals(listOf("NSC-NOT-READ"), part.result.diagnostics.map { it.code })
        assertEquals(0, unused(part))
        assertOnlyNamed(run(manifests(TlsTestSupport.model(), table(true))), "NSC-NOT-READ")
        val sound = run(manifests(TlsTestSupport.model(), table(false, own)))
        assertEquals(emptyList(), sound.result.diagnostics)
        assertEquals(1, unused(sound))
    }

    @Test
    fun `APK and AAB - an alias among the configurations is seen`() {
        fun apk(alias: Boolean): Boolean {
            val block = TableBlock()
            val pkg = block.newPackage(0x7f, "com.example.bank")
            val id = pkg.getOrCreate("", "xml", "nsc").apply { setValueAsString("res/xml/nsc.xml") }.resourceId
            val v24 = pkg.getOrCreate("v24", "xml", "nsc")
            if (alias) v24.setValueAsReference(0x7f990000) else v24.setValueAsString("res/xml-v24/nsc.xml")
            block.refreshFull()
            return TableFixtures.arsc(block).hasOtherThanFiles(ResRef(id, "xml", "nsc"))
        }
        fun aab(alias: Boolean): Boolean {
            val file = Resources.Item.newBuilder().setFile(Resources.FileReference.newBuilder().setPath("res/xml/nsc.xml"))
            val v24 = if (alias) Resources.Item.newBuilder().setRef(Resources.Reference.newBuilder().setId(0x7f990000)) else file
            val entry = Resources.Entry.newBuilder().setName("nsc").setEntryId(Resources.EntryId.newBuilder().setId(0))
            for ((sdk, item) in listOf(0 to file, 24 to v24)) {
                val config = com.android.aapt.ConfigurationOuterClass.Configuration.newBuilder().setSdkVersion(sdk)
                entry.addConfigValue(Resources.ConfigValue.newBuilder().setConfig(config).setValue(Resources.Value.newBuilder().setItem(item)))
            }
            val type = Resources.Type.newBuilder().setName("xml").setTypeId(Resources.TypeId.newBuilder().setId(1)).addEntry(entry)
            val pkg = Resources.Package.newBuilder().setPackageId(Resources.PackageId.newBuilder().setId(0x7f)).addType(type)
            return TableFixtures.pb(Resources.ResourceTable.newBuilder().addPackage(pkg).build()).hasOtherThanFiles(ResRef(0x7f010000, "xml", "nsc"))
        }
        assertEquals(listOf(true, false, true, false), listOf(apk(true), apk(false), aab(true), aab(false)))
    }

    @Test
    fun `APK and AAB - one of two configurations without its file is named`() {
        for (view in listOf(ManifestTestSupport.apk(), ManifestTestSupport.aab())) {
            val container = if (view.kind == InputKind.AAB) "base/" else ""
            val prefix = "res/xml-v24/"
            val files = view.containers.associateWith { c ->
                view.entries().filter { it.container == c && !(c == container && it.path.startsWith(prefix)) }.associate { it.path to view.bytes(it, Long.MAX_VALUE) }
            }
            val set = ManifestTestSupport.run(MapArtifactView(view.kind, files)).set
            val r = run(set)
            assertTrue(protocols(r).isNotEmpty())
            assertEquals(listOf("NSC-NOT-READ" to DiagnosticStatus.FAILED), r.result.diagnostics.map { it.code to it.status }, view.kind.toString())
            assertEquals(CoverageLevel.REDUCED, r.result.coverageSignals.single { it.code == "NSC-NOT-READ" }.affects)
        }
    }
}
