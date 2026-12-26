package dev.cbomatic.api

import kotlinx.serialization.Serializable

/** Target platform of a scan; open so that a plug-in can add one (Appendix F). */
@JvmInline
@Serializable
public value class Platform(public val id: String) {
    /** Built-in platforms. */
    public companion object {
        public val ANDROID: Platform = Platform("android")
    }
}

/** Kind of input file; open so that a plug-in can add one (iOS, Appendix F). */
@JvmInline
@Serializable
public value class InputKind(public val id: String) {
    /** Built-in input kinds. */
    public companion object {
        public val APK: InputKind = InputKind("apk")
        public val APKS: InputKind = InputKind("apks")
        public val AAB: InputKind = InputKind("aab")

        /** An installed split set: one base APK and its `split_*.apk` files, as `adb pull` gives them (§4.6, FR-1). */
        public val SPLIT_SET: InputKind = InputKind("split_set")
        public val AAR: InputKind = InputKind("aar")
        public val JAR: InputKind = InputKind("jar")
    }

    /** `.apks` and installed split sets: every APK is a container of its own, the top level holds no app files. */
    public val hasApkContainers: Boolean get() = this == APKS || this == SPLIT_SET
}

/** Path of a field inside an asset, used as a key for field provenance, e.g. `relatedCryptoMaterialProperties.state`. */
@JvmInline
@Serializable
public value class FieldPath(public val p: String) : Comparable<FieldPath> {
    override fun compareTo(other: FieldPath): Int = p.compareTo(other.p)
}
