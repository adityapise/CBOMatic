package dev.cbomatic.analyzers.manifest

/** Builds [ManifestData] from the neutral tree; the same code for both front ends, so their values agree. */
public object ManifestReader {
    private const val MAIN = "android.intent.action.MAIN"
    private const val LAUNCHER = "android.intent.category.LAUNCHER"
    private val KINDS = mapOf(
        "activity" to ComponentKind.ACTIVITY,
        "activity-alias" to ComponentKind.ACTIVITY_ALIAS,
        "service" to ComponentKind.SERVICE,
        "receiver" to ComponentKind.RECEIVER,
        "provider" to ComponentKind.PROVIDER,
    )

    /** [entry] is the manifest's path, for the exception when [root] is not `<manifest>`. */
    public fun read(root: XmlElement, entry: String, table: ResourceTable?, stringValue: (Int) -> String?): ManifestData {
        if (root.name != "manifest") throw MalformedResourceException(entry, "root element is not <manifest>")
        val pkg = root.plainAttr("package")?.let { text(it.value) }.orEmpty()
        val usesSdk = root.child("uses-sdk")
        val app = root.child("application")
        val components = app?.children?.mapNotNull { e ->
            val kind = KINDS[e.name] ?: return@mapNotNull null
            val name = e.attr(AndroidAttr.NAME)?.let { text(it.value) } ?: return@mapNotNull null
            ManifestComponent(kind, fullClass(pkg, name), bool(e.attr(AndroidAttr.ENABLED)) ?: true)
        }.orEmpty().sortedWith(compareBy<ManifestComponent> { it.kind }.thenBy { it.className }).distinct()
        val launcherElements = app?.children.orEmpty().filter { it.name == "activity" || it.name == "activity-alias" }.filter { a ->
            a.children("intent-filter").any { f ->
                f.children("action").any { it.attr(AndroidAttr.NAME)?.let { n -> text(n.value) } == MAIN } &&
                    f.children("category").any { it.attr(AndroidAttr.NAME)?.let { n -> text(n.value) } == LAUNCHER }
            }
        }
        val launchers = launcherElements.mapNotNull { a -> a.attr(AndroidAttr.NAME)?.let { fullClass(pkg, text(it.value)) } }.distinct().sorted()
        val aliasTargets = launcherElements.filter { it.name == "activity-alias" && bool(it.attr(AndroidAttr.ENABLED)) != false }
            .mapNotNull { a -> a.attr(AndroidAttr.TARGET_ACTIVITY)?.let { fullClass(pkg, text(it.value)) } }.distinct().sorted()
        val permissions = (root.children("uses-permission") + root.children("uses-permission-sdk-23"))
            .mapNotNull { e -> e.attr(AndroidAttr.NAME)?.let { text(it.value) } }.distinct().sorted()
        val nscRef = (app?.attr(AndroidAttr.NETWORK_SECURITY_CONFIG)?.value as? AttrValue.Ref)?.takeUnless { it.isNull }?.let { ref ->
            table?.name(ref.id) ?: ResRef(ref.id, "xml", ref.name.substringAfter('/').ifEmpty { "0x%08x".format(ref.id) })
        }
        val cleartext = app?.attr(AndroidAttr.USES_CLEARTEXT)
        val cleartextRef = (cleartext?.value as? AttrValue.Ref)?.takeUnless { it.isNull }
        val usesCleartext = if (cleartextRef != null) table?.boolValue(cleartextRef.id) else bool(cleartext)
        val label = app?.attr(AndroidAttr.LABEL)?.value?.let { v ->
            when (v) {
                is AttrValue.Ref -> stringValue(v.id)
                else -> text(v)
            }
        }
        return ManifestData(
            packageName = pkg,
            versionCode = int(root.attr(AndroidAttr.VERSION_CODE)),
            versionName = root.attr(AndroidAttr.VERSION_NAME)?.let { text(it.value) },
            minSdk = int(usesSdk?.attr(AndroidAttr.MIN_SDK))?.toInt(),
            targetSdk = int(usesSdk?.attr(AndroidAttr.TARGET_SDK))?.toInt(),
            debuggable = bool(app?.attr(AndroidAttr.DEBUGGABLE)) ?: false,
            usesCleartextTraffic = usesCleartext,
            hasCode = bool(app?.attr(AndroidAttr.HAS_CODE)) ?: true,
            label = label,
            networkSecurityConfig = nscRef,
            applicationClass = app?.attr(AndroidAttr.NAME)?.let { fullClass(pkg, text(it.value)) },
            launcherActivities = launchers,
            components = components,
            permissions = permissions,
            split = root.plainAttr("split")?.let { text(it.value) }?.ifEmpty { null },
            isSplitRequired = bool(root.attr(AndroidAttr.IS_SPLIT_REQUIRED)) ?: false,
            requiredSplitTypes = typeList(root.androidAttr(AndroidAttr.REQUIRED_SPLIT_TYPES, "requiredSplitTypes")),
            splitTypes = typeList(root.androidAttr(AndroidAttr.SPLIT_TYPES, "splitTypes")),
            playSplitsRequired = app?.children("meta-data").orEmpty().any { m ->
                m.attr(AndroidAttr.NAME)?.let { text(it.value) } == PLAY_SPLITS_REQUIRED && bool(m.attr(AndroidAttr.VALUE)) == true
            },
            launcherAliasTargets = aliasTargets,
            usesCleartextUnresolved = cleartextRef != null && usesCleartext == null,
        )
    }

    /** Meta-data Play and bundletool add to a base APK that needs its config splits. */
    public const val PLAY_SPLITS_REQUIRED: String = "com.android.vending.splits.required"

    /** By framework ID; by name when a tool wrote the attribute without one (API 33 attributes, older aapt2). */
    private fun XmlElement.androidAttr(id: Int, name: String): XmlAttr? = attr(id) ?: attributes.firstOrNull { it.name == name }

    /** `base__abi,base__density` → sorted, trimmed, distinct; empty parts dropped. */
    private fun typeList(a: XmlAttr?): List<String> =
        a?.let { text(it.value) }?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }?.distinct()?.sorted().orEmpty()

    /** `.Main` and `Main` resolve against the package; a dotted name is already qualified. */
    public fun fullClass(pkg: String, name: String): String = when {
        name.startsWith(".") -> pkg + name
        !name.contains('.') && pkg.isNotEmpty() -> "$pkg.$name"
        else -> name
    }

    private fun text(v: AttrValue): String = when (v) {
        is AttrValue.Str -> v.value
        is AttrValue.IntValue -> v.value.toString()
        is AttrValue.Bool -> v.value.toString()
        is AttrValue.Ref -> "@0x%08x".format(v.id)
        is AttrValue.Other -> v.text
    }

    private fun int(a: XmlAttr?): Long? = when (val v = a?.value) {
        is AttrValue.IntValue -> v.value
        is AttrValue.Str -> v.value.toLongOrNull()
        else -> null
    }

    private fun bool(a: XmlAttr?): Boolean? = when (val v = a?.value) {
        is AttrValue.Bool -> v.value
        is AttrValue.Str -> v.value.toBooleanStrictOrNull()
        is AttrValue.IntValue -> v.value != 0L
        else -> null
    }
}
