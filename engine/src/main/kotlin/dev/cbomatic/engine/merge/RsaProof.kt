package dev.cbomatic.engine.merge

/**
 * F02a: what one place proves about an RSA cipher. A padding rule with a `proof:` hits only if some place has that
 * proof, and its evidence, owner and vendor action come from those places.
 */
public object RsaProof {
    /** PKCS#1 v1.5: this place encrypts or wraps. */
    public const val ENCRYPT: String = "encrypt"

    /** No padding: this place wraps, or encrypts a text, and never uses a private key. */
    public const val RAW_WEAK: String = "raw-weak"

    /**
     * No padding: somebody has to look. This place is not proven weak, and it is no proven signature or verification,
     * or one `init` has no readable mode, or the signed bytes are a text, so nothing padded them.
     */
    public const val RAW_OPEN: String = "raw-open"

    /** PKCS#1 v1.5: the scan could not see whether this place encrypts (F02b). */
    public const val USE_OPEN: String = "use-open"

    /**
     * This place uses a signature that is more than a certificate's own self-signature (F02i). Only on an asset that
     * also has a self-signature; the engine asks for it, so it is no `proof:` of a rule pack.
     */
    public const val SIGNATURE_USED: String = "signature-used"

    public val ALL: Set<String> = setOf(ENCRYPT, RAW_WEAK, RAW_OPEN, USE_OPEN)

    /** The proofs of one place with the JCA functions [functions]; [padding] is the normalised one. */
    public fun of(padding: String?, functions: List<String>, textInput: Boolean, privateKey: Boolean, modeUnknown: Boolean): List<String> = when (padding) {
        "pkcs1v15" -> {
            val encrypts = "encrypt" in functions || "wrap" in functions
            listOfNotNull(ENCRYPT.takeIf { encrypts }, USE_OPEN.takeIf { !encrypts && (modeUnknown || functions.isEmpty()) })
        }
        "raw" -> {
            val weak = !privateKey && ("wrap" in functions || "encrypt" in functions && textInput)
            val proven = functions.isNotEmpty() && functions.all { it == "sign" || it == "verify" } && !(textInput && "sign" in functions)
            listOfNotNull(RAW_WEAK.takeIf { weak }, RAW_OPEN.takeIf { !weak && (modeUnknown || !proven) })
        }
        else -> emptyList()
    }
}
