package dev.cbomatic.outputs.cyclonedx

import dev.cbomatic.outputs.schema.CdxValidator
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * CycloneDX 1.7.2 enums the writer must respect so that every CBOM validates. A value outside an enum is replaced by the
 * enum's catch-all (or omitted) and kept verbatim in a `cbomatic:` property (§5.2: unknown strings kept in a property).
 * Algorithm families and curves are read once from the bundled `cryptography-defs.schema.json`; the short enums are
 * copied from `bom-1.7.schema.json` (`CdxAssetMappingTest` checks them against the bundled schema).
 */
internal object CdxEnums {
    val PRIMITIVES: Set<String> = setOf(
        "drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf", "key-agree", "kem", "ae",
        "combiner", "key-wrap", "other", "unknown",
    )
    val MODES: Set<String> = setOf("cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "other", "unknown")
    val PADDINGS: Set<String> = setOf("pkcs5", "pkcs7", "pkcs1v15", "oaep", "raw", "other", "unknown")
    val FUNCTIONS: Set<String> = setOf(
        "generate", "keygen", "encrypt", "decrypt", "digest", "tag", "keyderive", "sign", "verify", "encapsulate", "decapsulate",
        "other", "unknown",
    )
    val KEY_STATES: Set<String> = setOf("pre-activation", "active", "suspended", "deactivated", "compromised", "destroyed")
    val PROTOCOL_TYPES: Set<String> = setOf(
        "tls", "ssh", "ipsec", "ike", "sstp", "wpa", "dtls", "quic", "eap-aka", "eap-aka-prime", "prins", "5g-aka", "other", "unknown",
    )
    val COMMON_EXTENSIONS: Set<String> = setOf(
        "basicConstraints", "keyUsage", "extendedKeyUsage", "subjectAlternativeName", "authorityKeyIdentifier",
        "subjectKeyIdentifier", "authorityInformationAccess", "certificatePolicies", "crlDistributionPoints",
        "signedCertificateTimestamp",
    )

    private val defs: JsonObject by lazy {
        val text = CdxValidator.resource("cryptography-defs.schema.json").use { it.readBytes().toString(Charsets.UTF_8) }
        Json.parseToJsonElement(text).jsonObject.getValue("definitions").jsonObject
    }

    /** `algorithmFamiliesEnum` of the bundled registry schema. */
    val FAMILIES: Set<String> by lazy { enumOf("algorithmFamiliesEnum") }

    /** `ellipticCurvesEnum` of the bundled registry schema (`nist/P-256`, `secg/secp256r1`, …). */
    val CURVES: Set<String> by lazy { enumOf("ellipticCurvesEnum") }

    private fun enumOf(name: String): Set<String> =
        defs.getValue(name).jsonObject.getValue("enum").jsonArray.map { it.jsonPrimitive.content }.toSortedSet()
}
