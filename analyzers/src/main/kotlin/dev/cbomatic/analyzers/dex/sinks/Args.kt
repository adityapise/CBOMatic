package dev.cbomatic.analyzers.dex.sinks

import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.EntropyClass
import dev.cbomatic.api.SecretValue
import dev.cbomatic.api.SecretValues

/**
 * Reading [ArgValue]s as the rule layer needs them. The encodings P07 must produce: `int`/`long` as decimal, `boolean`
 * as `true`/`false` (or `1`/`0`), `byte[]` as lower-case hex (Appendix C), `char[]` and `String` as the text,
 * `String[]` as the elements joined with `\n`.
 */
internal object Args {
    fun text(v: ArgValue?): String? = (v as? ArgValue.Const)?.v

    fun int(v: ArgValue?): Int? = text(v)?.toIntOrNull()

    fun bool(v: ArgValue?): Boolean? = when (text(v)) {
        "true", "1" -> true
        "false", "0" -> false
        else -> null
    }

    fun strings(v: ArgValue?): List<String>? = text(v)?.split('\n')?.filter { it.isNotEmpty() }

    fun hexBytes(text: String): ByteArray? {
        if (text.length % 2 != 0 || !text.all { it in '0'..'9' || it in 'a'..'f' }) return null
        return ByteArray(text.length / 2) { i -> text.substring(2 * i, 2 * i + 2).toInt(HEX).toByte() }
    }

    /** Confidence of a call site from its algorithm argument (§5.1.2 table: constant HIGH, value set MEDIUM, runtime LOW). */
    fun confidence(v: ArgValue?): Confidence = when (v) {
        is ArgValue.Const -> Confidence.HIGH
        is ArgValue.Possible -> Confidence.MEDIUM
        else -> Confidence.LOW
    }

    /**
     * The only way a SECRET argument (§5.1.4) becomes part of a finding: its shape. [type] is the parameter's
     * descriptor (`[B` hex bytes, `[C` or `Ljava/lang/String;` text). A value set gives the shape of its longest
     * member, LOW entropy. Runtime stays Runtime. A secret that is a [ArgValue.Secret] already passes through.
     */
    fun secret(v: ArgValue?, type: String): ArgValue? = when (v) {
        null -> null
        is ArgValue.Const -> shape(v.v, type).secret
        is ArgValue.Possible -> {
            val shapes = v.values.map { shape(it.v, type).secret }
            ArgValue.Secret(shapes.maxOf { it.length }, shapes.all { it.printable }, EntropyClass.LOW)
        }
        is ArgValue.Secret -> v
        else -> ArgValue.Runtime
    }

    /** Shape and (HIGH entropy only) fingerprint of a constant secret; the bytes are not kept. */
    fun shape(text: String, type: String): SecretValue = when (type) {
        "[B" -> SecretValues.fromBytes(hexBytes(text) ?: text.toByteArray(Charsets.UTF_8))
        else -> SecretValues.fromChars(text.toCharArray())
    }

    fun isConstant(v: ArgValue?): Boolean = v is ArgValue.Const || v is ArgValue.Possible

    private const val HEX = 16
}
