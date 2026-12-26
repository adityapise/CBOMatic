@file:OptIn(ExperimentalSerializationApi::class)

package dev.cbomatic.api

import dev.cbomatic.api.ModelOrder.requireSortedDistinct
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonClassDiscriminator

private const val MAX_CONST_BYTES = 4096
private const val MIN_VALUES = 2
private const val MAX_VALUES = 16

/** A resolved call argument (§6.1). A secret argument exists only as [Secret]: its bytes never enter the model. */
@Serializable
@JsonClassDiscriminator("kind")
public sealed interface ArgValue {
    /** A constant; at most 4 KiB of UTF-8, byte arrays as lower-case hex. */
    @Serializable
    @SerialName("const")
    public data class Const(val v: String) : ArgValue {
        init {
            require(v.toByteArray(Charsets.UTF_8).size <= MAX_CONST_BYTES) { "constant longer than $MAX_CONST_BYTES bytes" }
        }
    }

    /** The shape of a secret: length in bytes, printable or not, and its entropy class (A.15). Build it with [SecretValues]. */
    @Serializable
    @SerialName("secret")
    public data class Secret(val length: Int, val printable: Boolean, val entropy: EntropyClass) : ArgValue {
        init {
            require(length >= 0) { "negative secret length" }
            require(!printable || entropy == EntropyClass.LOW) { "a printable secret is always low-entropy" }
        }
    }

    /** A value known only at run time. */
    @Serializable
    @SerialName("runtime")
    public data object Runtime : ArgValue

    /** One of 2 to 16 possible constants, sorted and distinct. */
    @Serializable
    @SerialName("set")
    public data class Possible(val values: List<Const>) : ArgValue {
        init {
            require(values.size in MIN_VALUES..MAX_VALUES) { "a value set holds $MIN_VALUES..$MAX_VALUES values" }
            requireSortedDistinct(values, ModelOrder.const, "values")
        }
    }
}
