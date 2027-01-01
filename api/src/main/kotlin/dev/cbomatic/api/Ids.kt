package dev.cbomatic.api

import kotlinx.serialization.Serializable

/** Target platform of a scan; open so that a plug-in can add one (Appendix F). */
@JvmInline
@Serializable
public value class Platform(public val id: String) {
    /** Built-in platforms. */
    public companion object {
        public val ANDROID: Platform = Platform("android")
        public val IOS: Platform = Platform("ios")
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

        /** An iOS app archive. Ingest still refuses it (`CBM-E001`). */
        public val IPA: InputKind = InputKind("ipa")

        /** Ingest stopped before the kind was known (the entry-count limit). Never shown as an app kind. */
        public val UNDETERMINED: InputKind = InputKind("not determined")
    }

    /** `.apks` and installed split sets: every APK is a container of its own, the top level holds no app files. */
    public val hasApkContainers: Boolean get() = this == APKS || this == SPLIT_SET

    /** A whole Android app, which the Android app analyzers accept; not a library (`.aar`, `.jar`). */
    public val isAndroidApp: Boolean get() = this == APK || this == APKS || this == AAB || this == SPLIT_SET

    /** A library (`.aar`, `.jar`): class files, no host app, no signer. */
    public val isLibrary: Boolean get() = this == AAR || this == JAR

    /** The platform this kind belongs to. A kind not listed here is an error, never Android by default. */
    public val platform: Platform
        get() = when (this) {
            APK, APKS, AAB, SPLIT_SET, AAR, JAR -> Platform.ANDROID
            IPA -> Platform.IOS
            UNDETERMINED -> Platform("not determined")
            else -> error("no platform is defined for input kind '$id'")
        }
}

/** Path of a field inside an asset, used as a key for field provenance, e.g. `relatedCryptoMaterialProperties.state`. */
@JvmInline
@Serializable
public value class FieldPath(public val p: String) : Comparable<FieldPath> {
    override fun compareTo(other: FieldPath): Int = p.compareTo(other.p)
}
