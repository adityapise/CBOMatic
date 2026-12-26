package dev.cbomatic.analyzers.material

import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.EntropyClass

/**
 * Snippet text for material that must never be shown (§5.5, §11.3): only the shape, never a byte of the value.
 * Used wherever an output would otherwise carry an excerpt of private or secret material.
 */
public object Redaction {
    private const val BITS_PER_BYTE = 8

    /** `<redacted: 128-bit secret, low-entropy>`. */
    public fun secret(s: ArgValue.Secret): String {
        val entropy = if (s.entropy == EntropyClass.HIGH) "high-entropy" else "low-entropy"
        return "<redacted: ${s.length * BITS_PER_BYTE}-bit secret, $entropy>"
    }

    /** `<redacted: RSA 2048-bit private key>`; `<redacted: encrypted private key>` when nothing is known. */
    public fun privateKey(keyType: String, size: Int?): String =
        "<redacted: $keyType ${size?.let { "$it-bit " }.orEmpty()}private key>"
}
