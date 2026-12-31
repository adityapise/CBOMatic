package dev.cbomatic.analyzers.manifest

/** Typed value of a compiled XML attribute; the same for AXML (ARSCLib) and aapt2 protobuf XML. */
public sealed interface AttrValue {
    public data class Str(val value: String) : AttrValue

    public data class IntValue(val value: Long) : AttrValue

    public data class Bool(val value: Boolean) : AttrValue

    /** A resource reference (`@xml/…`, `@string/…`). */
    public data class Ref(val id: Int, val name: String = "") : AttrValue {
        /** `@null` is a reference to nothing: ID 0, and in an AAB no name either. */
        public val isNull: Boolean get() = id == 0 && name.isEmpty()
    }

    /** Any other compiled value (dimension, colour, …), as text. */
    public data class Other(val text: String) : AttrValue
}

/** One attribute: local name, framework resource ID (0 when none) and value. */
public data class XmlAttr(val name: String, val resourceId: Int, val value: AttrValue)

/** A neutral XML element tree built by both front ends (P05 decision 8), read by the manifest and NSC code. */
public data class XmlElement(
    val name: String,
    val attributes: List<XmlAttr>,
    val children: List<XmlElement>,
    /** Text content of the element, trimmed (`<pin>` digests). */
    val text: String = "",
) {
    public fun attr(resourceId: Int): XmlAttr? = attributes.firstOrNull { it.resourceId == resourceId }

    /** An attribute without a framework ID (`package`, `split`). */
    public fun plainAttr(name: String): XmlAttr? = attributes.firstOrNull { it.resourceId == 0 && it.name == name }

    public fun children(name: String): List<XmlElement> = children.filter { it.name == name }

    public fun child(name: String): XmlElement? = children.firstOrNull { it.name == name }
}

/** Android framework attribute IDs (`android.R.attr`). */
public object AndroidAttr {
    public const val LABEL: Int = 0x01010001
    public const val NAME: Int = 0x01010003
    public const val HAS_CODE: Int = 0x0101000c
    public const val ENABLED: Int = 0x0101000e
    public const val DEBUGGABLE: Int = 0x0101000f
    public const val TARGET_ACTIVITY: Int = 0x01010202
    public const val MIN_SDK: Int = 0x0101020c
    public const val VERSION_CODE: Int = 0x0101021b
    public const val VERSION_NAME: Int = 0x0101021c
    public const val TARGET_SDK: Int = 0x01010270
    public const val USES_CLEARTEXT: Int = 0x010104ec
    public const val NETWORK_SECURITY_CONFIG: Int = 0x01010527
    public const val IS_SPLIT_REQUIRED: Int = 0x01010591
    public const val VALUE: Int = 0x01010024

    /** API 33 (`android.R.attr.requiredSplitTypes` 16844366, `splitTypes` 16844367). */
    public const val REQUIRED_SPLIT_TYPES: Int = 0x0101064e
    public const val SPLIT_TYPES: Int = 0x0101064f
}
