package dev.cbomatic.api

/** The shape of a secret plus, for high entropy only, its SHA-256. Holds no secret byte. */
public data class SecretValue(val secret: ArgValue.Secret, val sha256IfHighEntropy: String?)

/**
 * Builds [ArgValue.Secret] from raw bytes with the A.15 entropy formula. The bytes are read once and not kept;
 * the caller should clear its own copy.
 */
public object SecretValues {
    private const val MIN_HIGH_BITS = 112
    private const val BITS_PER_BYTE = 8
    private const val PRINTABLE_FIRST = 0x20
    private const val PRINTABLE_LAST = 0x7E

    public fun fromBytes(bytes: ByteArray): SecretValue {
        val printable = bytes.all { (it.toInt() and 0xff) in PRINTABLE_FIRST..PRINTABLE_LAST }
        val high = !printable && !periodic(bytes) && !sequential(bytes) && estimatedBits(bytes) >= MIN_HIGH_BITS
        val entropy = if (high) EntropyClass.HIGH else EntropyClass.LOW
        return SecretValue(
            ArgValue.Secret(bytes.size, printable, entropy),
            if (high) Hashing.sha256Hex(bytes) else null,
        )
    }

    /** A `char[]` password is always LOW and never hashed (A.15). */
    public fun fromChars(chars: CharArray): SecretValue =
        SecretValue(ArgValue.Secret(chars.size, chars.all { it.code in PRINTABLE_FIRST..PRINTABLE_LAST }, EntropyClass.LOW), null)

    /** Exists p in 1..len/2 with b[i] == b[i+p] for all i. */
    internal fun periodic(b: ByteArray): Boolean = (1..b.size / 2).any { p -> (0 until b.size - p).all { b[it] == b[it + p] } }

    /** All consecutive byte deltas are equal (all-equal bytes included); fewer than 3 bytes count as sequential. */
    internal fun sequential(b: ByteArray): Boolean {
        if (b.size < 3) return true
        val d = (b[1] - b[0]) and 0xff
        return (1 until b.size - 1).all { ((b[it + 1] - b[it]) and 0xff) == d }
    }

    /** 8 * number of distinct byte values, capped at 8 * length. */
    internal fun estimatedBits(b: ByteArray): Int = minOf(BITS_PER_BYTE * b.toSet().size, BITS_PER_BYTE * b.size)
}
