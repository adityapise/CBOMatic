package dev.cbomatic.engine.normalise

import java.util.Locale

/**
 * A digest of the A.14 grammar, with its canonical spelling and base token. `SHA`/`SHA1`/`SHA-1` → `SHA-1`,
 * `SHA256` → `SHA-256` (the other SHA-2 sizes the same way), `SHA512/256` → `SHA-512/256`.
 */
public enum class Digest(public val canonical: String, public val base: String) {
    MD5("MD5", "MD5"),
    SHA1("SHA-1", "SHA1"),
    SHA224("SHA-224", "SHA224"),
    SHA256("SHA-256", "SHA256"),
    SHA384("SHA-384", "SHA384"),
    SHA512("SHA-512", "SHA512"),
    SHA512_256("SHA-512/256", "SHA512_256"),
    SHA3_256("SHA3-256", "SHA3_256"),
    SHA3_384("SHA3-384", "SHA3_384"),
    SHA3_512("SHA3-512", "SHA3_512"),
    ;

    public companion object {
        private val bySpelling: Map<String, Digest> = mapOf(
            "MD5" to MD5, "SHA" to SHA1, "SHA1" to SHA1, "SHA224" to SHA224, "SHA256" to SHA256, "SHA384" to SHA384,
            "SHA512" to SHA512, "SHA512/256" to SHA512_256, "SHA3256" to SHA3_256, "SHA3384" to SHA3_384, "SHA3512" to SHA3_512,
        )

        /** The digest spelled [text] (case and `-` ignored), or null. `NONE` is not a digest. */
        public fun parse(text: String): Digest? = bySpelling[text.trim().uppercase(Locale.ROOT).replace("-", "")]
    }
}

/** A named curve: its 1.7 registry spelling, the short form used in names, its size in bits and classical level. */
public data class Curve(val registry: String, val short: String, val bits: Int?, val classicalLevel: Int?)

/** Curve aliases (A.14): `secp256r1` = `prime256v1` = `P-256` = OID 1.2.840.10045.3.1.7, and so on. */
public object Curves {
    public val P192: Curve = Curve("nist/P-192", "P-192", 192, 80)
    public val P224: Curve = Curve("nist/P-224", "P-224", 224, 112)
    public val P256: Curve = Curve("nist/P-256", "P-256", 256, 128)
    public val P384: Curve = Curve("nist/P-384", "P-384", 384, 192)
    public val P521: Curve = Curve("nist/P-521", "P-521", 521, 256)
    public val SECP256K1: Curve = Curve("secg/secp256k1", "secp256k1", 256, null)
    public val C25519: Curve = Curve("other/Curve25519", "Curve25519", null, 128)
    public val C448: Curve = Curve("other/Curve448", "Curve448", null, 224)

    private val aliases: Map<String, Curve> = buildMap {
        listOf("SECP192R1", "PRIME192V1", "P-192", "P192", "NIST P-192", "NISTP192", "1.2.840.10045.3.1.1").forEach { put(it, P192) }
        listOf("SECP224R1", "P-224", "P224", "NIST P-224", "NISTP224", "1.3.132.0.33").forEach { put(it, P224) }
        listOf("SECP256R1", "PRIME256V1", "P-256", "P256", "NIST P-256", "NISTP256", "1.2.840.10045.3.1.7").forEach { put(it, P256) }
        listOf("SECP384R1", "P-384", "P384", "NIST P-384", "NISTP384", "1.3.132.0.34").forEach { put(it, P384) }
        listOf("SECP521R1", "P-521", "P521", "NIST P-521", "NISTP521", "1.3.132.0.35").forEach { put(it, P521) }
        listOf("SECP256K1", "1.3.132.0.10").forEach { put(it, SECP256K1) }
        listOf("X25519", "CURVE25519", "ED25519", "1.3.101.110", "1.3.101.112").forEach { put(it, C25519) }
        listOf("X448", "CURVE448", "ED448", "1.3.101.111", "1.3.101.113").forEach { put(it, C448) }
    }

    /** The curve named [text] (case ignored), or null. */
    public fun of(text: String): Curve? = aliases[text.trim().uppercase(Locale.ROOT)]

    /** `KeyPairGenerator("EC").initialize(bits)`: Android's providers pick the NIST prime curve of that size. */
    public fun forEcKeySize(bits: Int): Curve? = when (bits) {
        192 -> P192
        224 -> P224
        256 -> P256
        384 -> P384
        521 -> P521
        else -> null
    }
}

/** The A.14 value tables: OIDs, classical security levels and NIST PQC security categories. */
public object ValueTable {
    public const val RSA_ENCRYPTION: String = "1.2.840.113549.1.1.1"
    public const val RSA_OAEP: String = "1.2.840.113549.1.1.7"
    public const val RSA_PSS: String = "1.2.840.113549.1.1.10"
    public const val EC_PUBLIC_KEY: String = "1.2.840.10045.2.1"
    public const val DSA: String = "1.2.840.10040.4.1"
    public const val PBKDF2: String = "1.2.840.113549.1.5.12"
    public const val CHACHA20_POLY1305: String = "1.2.840.113549.1.9.16.3.18"
    public const val DES_CBC: String = "1.3.14.3.2.7"
    public const val DES_EDE3_CBC: String = "1.2.840.113549.3.7"
    public const val X25519: String = "1.3.101.110"
    public const val X448: String = "1.3.101.111"
    public const val ED25519: String = "1.3.101.112"
    public const val ED448: String = "1.3.101.113"

    /** A digest's OID, classical level (collision) and NIST category; only the rows A.14 lists. */
    public data class HashRow(val oid: String, val classical: Int, val quantum: Int)

    public val hashes: Map<Digest, HashRow> = mapOf(
        Digest.SHA1 to HashRow("1.3.14.3.2.26", 63, 0),
        Digest.SHA256 to HashRow("2.16.840.1.101.3.4.2.1", 128, 2),
        Digest.SHA384 to HashRow("2.16.840.1.101.3.4.2.2", 192, 4),
        Digest.SHA512 to HashRow("2.16.840.1.101.3.4.2.3", 256, 5),
        Digest.SHA3_256 to HashRow("2.16.840.1.101.3.4.2.8", 128, 2),
        Digest.MD5 to HashRow("1.2.840.113549.2.5", 0, 0),
    )

    public val hmacOids: Map<Digest, String> = mapOf(
        Digest.SHA1 to "1.2.840.113549.2.7",
        Digest.SHA256 to "1.2.840.113549.2.9",
        Digest.SHA384 to "1.2.840.113549.2.10",
        Digest.SHA512 to "1.2.840.113549.2.11",
    )

    public val rsaSignatureOids: Map<Digest, String> = mapOf(
        Digest.SHA256 to "1.2.840.113549.1.1.11",
        Digest.SHA1 to "1.2.840.113549.1.1.5",
        Digest.SHA384 to "1.2.840.113549.1.1.12",
        Digest.SHA512 to "1.2.840.113549.1.1.13",
    )

    public val ecdsaOids: Map<Digest, String> = mapOf(
        Digest.SHA256 to "1.2.840.10045.4.3.2",
        Digest.SHA384 to "1.2.840.10045.4.3.3",
        Digest.SHA512 to "1.2.840.10045.4.3.4",
    )

    /** AES OIDs by (key size, mode); only the A.14 rows. */
    public fun aesOid(keySize: Int?, mode: String?): String? = when (keySize to mode) {
        128 to "ecb" -> "2.16.840.1.101.3.4.1.1"
        128 to "cbc" -> "2.16.840.1.101.3.4.1.2"
        128 to "gcm" -> "2.16.840.1.101.3.4.1.6"
        192 to "cbc" -> "2.16.840.1.101.3.4.1.22"
        192 to "gcm" -> "2.16.840.1.101.3.4.1.26"
        256 to "cbc" -> "2.16.840.1.101.3.4.1.42"
        256 to "gcm" -> "2.16.840.1.101.3.4.1.46"
        else -> null
    }

    /** AES-128/192/256: classical level = key size; NIST category 1/3/5. */
    public fun aesQuantum(keySize: Int?): Int? = when (keySize) {
        128 -> 1
        192 -> 3
        256 -> 5
        else -> null
    }

    private val rsaLevels = listOf(15360 to 256, 7680 to 192, 3072 to 128, 2048 to 112, 1024 to 80)

    /** RSA/DSA classical level by modulus size, floored to the SP 800-57 rows; null below 1024 or unknown. */
    public fun rsaClassical(bits: Int?): Int? = bits?.let { b -> rsaLevels.firstOrNull { b >= it.first }?.second }

    /** 3DES: 3-key (168) → 112, 2-key (112) → 80. */
    public fun desedeClassical(keySize: Int?): Int? = when (keySize) {
        168 -> 112
        112 -> 80
        else -> null
    }

    /** A DESede key of 16 bytes is 2-key (112), 24 bytes 3-key (168). */
    public fun desedeKeySizeForBytes(bytes: Int): Int? = when (bytes) {
        16 -> 112
        24 -> 168
        else -> null
    }

    public data class PqcRow(val oid: String, val quantum: Int)

    public val mlKem: Map<String, PqcRow> = mapOf(
        "512" to PqcRow("2.16.840.1.101.3.4.4.1", 1),
        "768" to PqcRow("2.16.840.1.101.3.4.4.2", 3),
        "1024" to PqcRow("2.16.840.1.101.3.4.4.3", 5),
    )

    public val mlDsa: Map<String, PqcRow> = mapOf(
        "44" to PqcRow("2.16.840.1.101.3.4.3.17", 2),
        "65" to PqcRow("2.16.840.1.101.3.4.3.18", 3),
        "87" to PqcRow("2.16.840.1.101.3.4.3.19", 5),
    )
}
