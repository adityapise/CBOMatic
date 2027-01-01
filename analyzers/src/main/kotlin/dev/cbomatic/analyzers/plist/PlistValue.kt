package dev.cbomatic.analyzers.plist

import java.math.BigInteger

/** One value of a property list, the same for both formats. */
internal sealed interface PValue {
    data class Text(val value: String) : PValue
    data class Whole(val value: BigInteger) : PValue
    data class Real(val value: Double) : PValue
    data class Bool(val value: Boolean) : PValue

    /** Seconds since 2001-01-01T00:00:00Z. */
    data class Date(val seconds: Double) : PValue

    class Data(val bytes: ByteArray) : PValue {
        override fun equals(other: Any?): Boolean = other is Data && bytes.contentEquals(other.bytes)
        override fun hashCode(): Int = bytes.contentHashCode()
        override fun toString(): String = "Data(${bytes.size} bytes)"
    }

    data class Items(val items: List<PValue>) : PValue
    data class Dict(val entries: Map<String, PValue>) : PValue

    /** The value of a key that its dictionary holds more than once: nobody can say which one counts. */
    data object Twice : PValue
}

/** [maxValues] counts every value after expansion: an object used twice counts twice. */
internal data class PlistLimits(
    val maxBytes: Int = 4 * 1024 * 1024,
    val maxDepth: Int = 64,
    val maxValues: Long = 100_000,
    val maxSteps: Long = 10_000_000,
) {
    init {
        require(maxBytes > 0 && maxDepth in 1..512 && maxValues > 0 && maxSteps > 0)
    }
}

internal enum class PlistError {
    UNKNOWN_FORMAT, TOO_LARGE, TOO_DEEP, TOO_MANY_VALUES, BUDGET, CIRCLE, UNSUPPORTED, DOCTYPE, MALFORMED, NOT_A_DICTIONARY
}

/** Either [root] or [error], never a part of a tree. [steps] is the work done, the same in every run. */
internal data class PlistResult(val root: PValue?, val error: PlistError?, val steps: Long)
