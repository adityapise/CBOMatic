package dev.cbomatic.fixtures

import com.android.aapt.Resources.XmlElement
import com.android.aapt.Resources.XmlNode
import com.android.bundle.Commands.ApkDescription
import com.android.bundle.Commands.ApkSet
import com.android.bundle.Commands.BuildApksResult
import com.android.bundle.Commands.Variant
import com.android.bundle.Config.BundleConfig
import com.android.bundle.Config.Bundletool

/** Protobuf inputs built with the generated classes (A.18): `toc.pb`, `BundleConfig.pb`, XML trees, truncations. */
object PbBuilder {
    /** A `toc.pb` with one variant per list; each list holds the APK paths of one APK set. */
    fun toc(vararg variants: List<String>): ByteArray = BuildApksResult.newBuilder().apply {
        variants.forEachIndexed { i, paths ->
            addVariant(
                Variant.newBuilder().setVariantNumber(i).addApkSet(
                    ApkSet.newBuilder().apply { paths.forEach { addApkDescription(ApkDescription.newBuilder().setPath(it)) } },
                ),
            )
        }
    }.build().toByteArray()

    fun bundleConfig(version: String = "1.18.3"): ByteArray =
        BundleConfig.newBuilder().setBundletool(Bundletool.newBuilder().setVersion(version)).build().toByteArray()

    /** An XML element tree [depth] levels deep (for the protobuf recursion limit). */
    fun deepXml(depth: Int): ByteArray {
        var node = XmlNode.newBuilder().setElement(XmlElement.newBuilder().setName("leaf")).build()
        repeat(depth - 1) { node = XmlNode.newBuilder().setElement(XmlElement.newBuilder().setName("e").addChild(node)).build() }
        return node.toByteArray()
    }

    /**
     * [n] empty messages in the repeated field [field]: two bytes each on the wire, a whole object each when parsed
     * (§10 #3 memory amplification). Field 2 is `ResourceTable.package`, field 1 `BuildApksResult.variant`.
     */
    fun messageBomb(field: Int, n: Int): ByteArray {
        val tag = ((field shl 3) or 2).toByte()
        return ByteArray(n * 2) { i -> if (i % 2 == 0) tag else 0 }
    }

    fun truncated(bytes: ByteArray, keep: Int = bytes.size / 2): ByteArray = bytes.copyOf(keep)
}
