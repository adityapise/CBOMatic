package dev.cbomatic.analyzers.fuzz

import com.android.aapt.Resources
import com.android.aapt.Resources.XmlAttribute
import com.android.aapt.Resources.XmlNode
import dev.cbomatic.analyzers.manifest.AttrValue
import dev.cbomatic.analyzers.manifest.CanonicalManifestHash
import dev.cbomatic.analyzers.manifest.LoadedManifest
import dev.cbomatic.analyzers.manifest.MalformedResourceException
import dev.cbomatic.analyzers.manifest.ParseLimitException
import dev.cbomatic.analyzers.manifest.ResRef
import dev.cbomatic.analyzers.manifest.XmlElement
import dev.cbomatic.fixtures.android.AppSpec
import dev.cbomatic.fixtures.android.AxmlBuilder

/** The valid app around a fuzzed file, and what the later analyzers do with a loaded manifest and table. */
internal object FuzzApp {
    val spec = AppSpec()
    val apk: AxmlBuilder.Apk by lazy { AxmlBuilder.apk(spec) }

    /** Loads and reads everything the analyzers read; only the front ends' declared exceptions are accepted. */
    fun exercise(load: () -> LoadedManifest) {
        try {
            val loaded = load()
            CanonicalManifestHash.of(loaded.model)
            val table = loaded.resources ?: return
            val chars = table.strings().sumOf { (name, value) -> name.length.toLong() + value.length } + table.poolStrings().sumOf { it.length.toLong() }
            check(chars >= 0)
            val refs = table.xmlResources() + listOfNotNull(loaded.model.networkSecurityConfig, ResRef(apk.ids.labelId, "string", "app_name"))
            for (ref in refs) {
                table.name(ref.id)
                table.resolveFile(ref)
                table.resolveXml(ref)
            }
        } catch (_: MalformedResourceException) {
            return
        } catch (_: ParseLimitException) {
            return
        }
    }

    /** A neutral XML tree as aapt2 protobuf (NSC seeds). */
    fun node(e: XmlElement): XmlNode {
        val b = Resources.XmlElement.newBuilder().setName(e.name)
        for (a in e.attributes) {
            val attr = XmlAttribute.newBuilder().setName(a.name).setResourceId(a.resourceId)
            when (val v = a.value) {
                is AttrValue.Str -> attr.setValue(v.value)
                is AttrValue.Bool -> attr.setCompiledItem(Resources.Item.newBuilder().setPrim(Resources.Primitive.newBuilder().setBooleanValue(v.value)))
                is AttrValue.Ref -> attr.setCompiledItem(Resources.Item.newBuilder().setRef(Resources.Reference.newBuilder().setId(v.id)))
                is AttrValue.IntValue -> attr.setValue(v.value.toString())
                is AttrValue.Other -> attr.setValue(v.text)
            }
            b.addAttribute(attr)
        }
        e.children.forEach { b.addChild(node(it)) }
        if (e.text.isNotEmpty()) b.addChild(XmlNode.newBuilder().setText(e.text))
        return XmlNode.newBuilder().setElement(b).build()
    }
}
