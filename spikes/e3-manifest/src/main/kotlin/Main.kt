package e3

import com.android.aapt.ConfigurationOuterClass.Configuration
import com.android.aapt.Resources.ResourceTable
import com.android.aapt.Resources.XmlAttribute
import com.android.aapt.Resources.XmlNode
import com.android.bundle.Commands.BuildApksResult
import com.android.bundle.Config.BundleConfig
import com.google.protobuf.CodedInputStream
import com.reandroid.arsc.chunk.TableBlock
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import com.reandroid.arsc.chunk.xml.ResXmlDocument
import com.reandroid.arsc.chunk.xml.ResXmlElement
import java.io.ByteArrayInputStream
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile

// M0-02 spike (throwaway): ARSCLib on APKs, generated Kotlin-lite protobuf classes on AAB / .apks.

const val ATTR_NAME = 0x01010003
const val ATTR_DEBUGGABLE = 0x0101000f
const val ATTR_VERSION_CODE = 0x0101021b
const val ATTR_VERSION_NAME = 0x0101021c
const val ATTR_MIN_SDK = 0x0101020c
const val ATTR_TARGET_SDK = 0x01010270
const val ATTR_CLEARTEXT = 0x010104ec
const val ATTR_NSC = 0x01010527

/** The facts both front ends must agree on. */
data class Facts(
    val packageName: String?,
    val versionCode: Long?,
    val versionName: String?,
    val minSdk: Int?,
    val targetSdk: Int?,
    val debuggable: Boolean,
    val usesCleartextTraffic: Boolean?,
    val applicationClass: String?,
    val nscRef: String?,
    val nsc: List<Pair<String, String>>, // (qualifiers, xml)
) {
    fun scalars() = copy(nscRef = null, nsc = emptyList())
}

val FACTS = linkedMapOf<String, Facts>()

fun sha256(f: File): String =
    MessageDigest.getInstance("SHA-256").digest(f.readBytes()).joinToString("") { "%02x".format(it) }

fun ZipFile.bytes(name: String): ByteArray? = getEntry(name)?.let { e -> getInputStream(e).use { it.readBytes() } }

fun <T> parseLimited(bytes: ByteArray, parse: (CodedInputStream) -> T): T {
    val cis = CodedInputStream.newInstance(bytes)
    cis.setRecursionLimit(64)
    cis.setSizeLimit(bytes.size)
    return parse(cis)
}

// ---------------- APK: ARSCLib ----------------

fun apkFacts(manifestBytes: ByteArray, arscBytes: ByteArray?, read: (String) -> ByteArray?): Facts {
    val manifest = AndroidManifestBlock.load(ByteArrayInputStream(manifestBytes))
    val table = arscBytes?.let { TableBlock.load(ByteArrayInputStream(it)) }
    val app: ResXmlElement? = manifest.applicationElement
    val nscAttr = app?.searchAttributeByResourceId(ATTR_NSC)
    val nsc = mutableListOf<Pair<String, String>>()
    var nscRef: String? = null
    if (nscAttr != null && table != null) {
        val id = nscAttr.data
        nscRef = "0x%08x".format(id)
        for (entry in table.resolveReference(id)) {
            val path = entry.resValue?.valueAsString ?: continue
            val q = entry.resConfig?.qualifiers.orEmpty().ifEmpty { "(default)" }
            nscRef += " $q->$path"
            val xmlBytes = read(path) ?: continue
            val doc = ResXmlDocument()
            doc.readBytes(ByteArrayInputStream(xmlBytes))
            doc.setPackageBlock(table.pickOne())
            nsc += q to doc.serializeToXml()
        }
    }
    return Facts(
        packageName = manifest.packageName,
        versionCode = manifest.versionCode?.toLong(),
        versionName = manifest.versionName,
        minSdk = manifest.minSdkVersion,
        targetSdk = manifest.targetSdkVersion,
        debuggable = manifest.isDebuggable,
        usesCleartextTraffic = app?.searchAttributeByResourceId(ATTR_CLEARTEXT)?.let { it.data != 0 },
        applicationClass = manifest.applicationClassName,
        nscRef = nscRef,
        nsc = nsc,
    )
}

fun scanApk(file: File, label: String) {
    ZipFile(file).use { z ->
        val m = z.bytes("AndroidManifest.xml") ?: error("no manifest")
        printFacts(label, apkFacts(m, z.bytes("resources.arsc")) { z.bytes(it) })
    }
}

// ---------------- AAB: protobuf ----------------

fun XmlNode.attr(resId: Int): XmlAttribute? = element.attributeList.firstOrNull { it.resourceId == resId }

fun XmlNode.child(name: String): XmlNode? = element.childList.firstOrNull { it.hasElement() && it.element.name == name }

fun XmlAttribute.intValue(): Long? =
    if (compiledItem.hasPrim()) {
        val p = compiledItem.prim
        when {
            p.hasIntDecimalValue() -> p.intDecimalValue.toLong()
            p.hasIntHexadecimalValue() -> p.intHexadecimalValue.toLong()
            else -> null
        }
    } else {
        value.toLongOrNull()
    }

fun XmlAttribute.boolValue(): Boolean? =
    if (compiledItem.hasPrim() && compiledItem.prim.hasBooleanValue()) compiledItem.prim.booleanValue else value.toBooleanStrictOrNull()

/** Minimal proto XmlNode -> XML text, enough to compare with the APK side. */
fun XmlNode.toXml(indent: String = ""): String {
    if (!hasElement()) return if (text.isBlank()) "" else "$indent${text.trim()}\n"
    val e = element
    val attrs = e.attributeList.joinToString("") { " ${it.name}=\"${it.value}\"" }
    val kids = e.childList.joinToString("") { it.toXml("$indent  ") }
    return if (kids.isEmpty()) "$indent<${e.name}$attrs/>\n" else "$indent<${e.name}$attrs>\n$kids$indent</${e.name}>\n"
}

fun configString(c: Configuration): String {
    if (c == Configuration.getDefaultInstance()) return "(default)"
    val parts = mutableListOf<String>()
    if (c.sdkVersion != 0) parts += "v${c.sdkVersion}"
    if (c.locale.isNotEmpty()) parts += c.locale
    return parts.joinToString("-").ifEmpty { c.toString().replace("\n", " ") }
}

fun scanAab(file: File, label: String) {
    ZipFile(file).use { z ->
        val bc = parseLimited(z.bytes("BundleConfig.pb") ?: error("no BundleConfig.pb")) { BundleConfig.parseFrom(it) }
        println("[$label] BundleConfig.pb: bundletool.version=${bc.bundletool.version}")
        val modules = z.entries().asSequence().map { it.name }.filter { it.endsWith("/manifest/AndroidManifest.xml") }
            .map { it.substringBefore('/') }.sorted().toList()
        println("[$label] modules: $modules")
        val mod = "base"
        val root = parseLimited(z.bytes("$mod/manifest/AndroidManifest.xml") ?: error("no base manifest")) { XmlNode.parseFrom(it) }
        val table = z.bytes("$mod/resources.pb")?.let { b -> parseLimited(b) { ResourceTable.parseFrom(it) } }
        val usesSdk = root.child("uses-sdk")
        val app = root.child("application")
        val nscAttr = app?.attr(ATTR_NSC)
        val nsc = mutableListOf<Pair<String, String>>()
        var nscRef: String? = null
        if (nscAttr != null && table != null && nscAttr.compiledItem.hasRef()) {
            val id = nscAttr.compiledItem.ref.id
            nscRef = "0x%08x".format(id)
            val pkg = table.packageList.first { it.packageId.id == (id ushr 24) }
            val type = pkg.typeList.first { it.typeId.id == ((id ushr 16) and 0xff) }
            val entry = type.entryList.first { it.entryId.id == (id and 0xffff) }
            for (cv in entry.configValueList) {
                val path = cv.value.item.file.path
                val q = configString(cv.config)
                nscRef += " $q->$path"
                val x = z.bytes("$mod/$path") ?: continue
                nsc += q to parseLimited(x) { XmlNode.parseFrom(it) }.toXml()
            }
        }
        val facts = Facts(
            packageName = root.element.attributeList.firstOrNull { it.name == "package" }?.value,
            versionCode = root.attr(ATTR_VERSION_CODE)?.intValue(),
            versionName = root.attr(ATTR_VERSION_NAME)?.value,
            minSdk = usesSdk?.attr(ATTR_MIN_SDK)?.intValue()?.toInt(),
            targetSdk = usesSdk?.attr(ATTR_TARGET_SDK)?.intValue()?.toInt(),
            debuggable = app?.attr(ATTR_DEBUGGABLE)?.boolValue() ?: false,
            usesCleartextTraffic = app?.attr(ATTR_CLEARTEXT)?.boolValue(),
            applicationClass = app?.attr(ATTR_NAME)?.value,
            nscRef = nscRef,
            nsc = nsc,
        )
        printFacts(label, facts)
    }
}

// ---------------- .apks: toc.pb ----------------

fun scanApks(file: File, label: String) {
    ZipFile(file).use { z ->
        val toc = parseLimited(z.bytes("toc.pb") ?: error("no toc.pb")) { BuildApksResult.parseFrom(it) }
        println("[$label] toc.pb: bundletool.version=${toc.bundletool.version}, variants=${toc.variantCount}")
        val paths = toc.variantList.flatMap { v -> v.apkSetList.flatMap { s -> s.apkDescriptionList.map { it.path } } }.sorted()
        println("[$label] toc.pb apk paths (${paths.size}): $paths")
        println("[$label] paths missing from archive: ${paths.filter { z.getEntry(it) == null }}")
        val base = paths.firstOrNull { it.endsWith("base-master.apk") } ?: return
        val tmp = File.createTempFile("e3-", ".apk")
        try {
            tmp.writeBytes(z.bytes(base) ?: error("no $base"))
            scanApk(tmp, "$label!$base")
        } finally {
            tmp.delete()
        }
    }
}

fun printFacts(label: String, f: Facts) {
    println(
        "[$label] package=${f.packageName} versionCode=${f.versionCode} versionName=${f.versionName} " +
            "minSdk=${f.minSdk} targetSdk=${f.targetSdk} debuggable=${f.debuggable} usesCleartextTraffic=${f.usesCleartextTraffic}",
    )
    println("[$label] applicationClass=${f.applicationClass}")
    println("[$label] networkSecurityConfig=${f.nscRef}")
    for ((q, xml) in f.nsc) {
        println("[$label] NSC [$q]:")
        xml.lines().filter { it.isNotBlank() }.forEach { println("    $it") }
    }
    FACTS[label] = f
}

fun main(args: Array<String>) {
    for (path in args) {
        val f = File(path)
        if (!f.isFile) {
            println("SKIP (missing): $path")
            continue
        }
        val label = f.name
        println("== ${f.name}  sha256=${sha256(f)}  size=${f.length()}")
        try {
            when {
                f.name.endsWith(".aab") -> scanAab(f, label)
                f.name.endsWith(".apks") -> scanApks(f, label)
                else -> scanApk(f, label)
            }
        } catch (t: Throwable) {
            println("[$label] FAILED: ${t.javaClass.name}: ${t.message}")
            t.printStackTrace(System.out)
        }
        println()
    }
    val apk = FACTS["app-release.apk"]
    val aab = FACTS["app-release.aab"]
    val apksBase = FACTS.entries.firstOrNull { it.key.contains("base-master.apk") }?.value
    if (apk != null && aab != null) {
        val same = apk.scalars() == aab.scalars()
        println("COMPARE apk vs aab (scalars): " + if (same) "EQUAL" else "DIFFERENT\n  apk=${apk.scalars()}\n  aab=${aab.scalars()}")
        println("COMPARE apk vs aab NSC configs: apk=${apk.nsc.map { it.first }} aab=${aab.nsc.map { it.first }}")
    }
    if (apk != null && apksBase != null) {
        val same = apk.scalars() == apksBase.scalars()
        println("COMPARE apk vs .apks base-master (scalars): " + if (same) "EQUAL" else "DIFFERENT\n  apk=${apk.scalars()}\n  apks=${apksBase.scalars()}")
    }
}
