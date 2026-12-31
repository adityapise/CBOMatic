package dev.cbomatic.analyzers.manifest

/** A resource reference resolved to its name: `@xml/network_security_config`. */
public data class ResRef(val id: Int, val type: String, val name: String) {
    override fun toString(): String = "@$type/$name"
}

public enum class ComponentKind { ACTIVITY, ACTIVITY_ALIAS, SERVICE, RECEIVER, PROVIDER }

/** One manifest component; [className] is fully qualified (resolved against the package). */
public data class ManifestComponent(val kind: ComponentKind, val className: String, val enabled: Boolean)

/** Manifest facts (A.19); implemented once for both front ends ([ManifestData]). */
public interface ManifestModel {
    public val packageName: String
    public val versionCode: Long?
    public val versionName: String?
    public val minSdk: Int?
    public val targetSdk: Int?
    public val debuggable: Boolean
    public val usesCleartextTraffic: Boolean?
    public val hasCode: Boolean
    public val label: String?
    public val networkSecurityConfig: ResRef?
    public val applicationClass: String?
    public val launcherActivities: List<String>
    public val components: List<ManifestComponent>

    /** Activities that enabled MAIN/LAUNCHER aliases start (`targetActivity`), sorted; only for the entry points of A.15. */
    public val launcherAliasTargets: List<String>

    /** `uses-permission` and `uses-permission-sdk-23` names, sorted (P05 decision 5). */
    public val permissions: List<String>
    public val split: String?
    public val isSplitRequired: Boolean

    /** `android:requiredSplitTypes` (comma list in the manifest), sorted; Play writes `base__abi`, `base__density` (§4.6). */
    public val requiredSplitTypes: List<String>

    /** `android:splitTypes`: the split types this APK provides, sorted. */
    public val splitTypes: List<String>

    /** `<meta-data android:name="com.android.vending.splits.required" android:value="true"/>` in `<application>`. */
    public val playSplitsRequired: Boolean

    /** The base APK says it cannot run without its splits (§4.6, owner 23 Dec 2026). */
    public val needsSplits: Boolean get() = isSplitRequired || requiredSplitTypes.isNotEmpty() || playSplitsRequired
}

public data class ManifestData(
    override val packageName: String,
    override val versionCode: Long?,
    override val versionName: String?,
    override val minSdk: Int?,
    override val targetSdk: Int?,
    override val debuggable: Boolean,
    override val usesCleartextTraffic: Boolean?,
    override val hasCode: Boolean,
    override val label: String?,
    override val networkSecurityConfig: ResRef?,
    override val applicationClass: String?,
    override val launcherActivities: List<String>,
    override val components: List<ManifestComponent>,
    override val permissions: List<String>,
    override val split: String?,
    override val isSplitRequired: Boolean,
    override val requiredSplitTypes: List<String> = emptyList(),
    override val splitTypes: List<String> = emptyList(),
    override val playSplitsRequired: Boolean = false,
    override val launcherAliasTargets: List<String> = emptyList(),
    /** `usesCleartextTraffic` names a resource that was not read: [usesCleartextTraffic] is null and means nothing. */
    val usesCleartextUnresolved: Boolean = false,
) : ManifestModel

/** One configuration of an XML resource: qualifiers (`""` = default), container-relative path, parsed tree. */
public data class ResolvedXml(val qualifiers: String, val path: String, val xml: XmlElement)

/** One configuration of a file resource (`@raw/…`); bytes are read later through the view. */
public data class ResolvedFile(val qualifiers: String, val path: String)

/** Resource lookups, always through the table (shortened paths, §5.3). */
public interface ResourceTable {
    /** Default configuration first, then the others by number of qualifiers and qualifier string (A.19). */
    public fun resolveXml(ref: ResRef): List<ResolvedXml>

    /** `@raw/…` and other file resources, in the same order. */
    public fun resolveFile(ref: ResRef): List<ResolvedFile>

    /** True if a configuration of [ref] is not a file but, say, an alias to another resource: [resolveFile] leaves it out. */
    public fun hasOtherThanFiles(ref: ResRef): Boolean = false

    /** Name of a resource ID, or null if the table does not define it. */
    public fun name(id: Int): ResRef?

    /** A bool resource, or null if the table cannot tell: not there, not a bool, or configurations that differ. */
    public fun boolValue(id: Int): Boolean? = null

    /** String resources: name → value, default configuration only (material scan, P14b). */
    public fun strings(): Sequence<Pair<String, String>>

    /** Every string of the table's value pool (material scan). */
    public fun poolStrings(): Sequence<String>

    /** Every `@xml/…` resource of the table (unused-NSC check, P11a). */
    public fun xmlResources(): List<ResRef>

    public companion object {
        /** Order of configurations: default first, then fewer qualifiers, then qualifier string (A.19). */
        public val CONFIG_ORDER: Comparator<String> =
            compareBy<String> { if (it.isEmpty()) 0 else it.split('-').size }.thenBy { it }
    }
}
