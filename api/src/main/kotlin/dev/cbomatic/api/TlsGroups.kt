package dev.cbomatic.api

/** Names of the IANA TLS Supported Groups registry that `SSLParameters.setNamedGroups` takes. */
public object TlsGroups {
    private val IANA: Map<String, String> = listOf(
        "x25519", "x448", "secp192r1", "secp224r1", "secp256k1", "secp256r1", "secp384r1", "secp521r1",
        "brainpoolP256r1tls13", "brainpoolP384r1tls13", "brainpoolP512r1tls13",
        "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192",
        "MLKEM512", "MLKEM768", "MLKEM1024", "SecP256r1MLKEM768", "X25519MLKEM768", "SecP384r1MLKEM1024",
        "SecP256r1MLKEM512", "MLKEM512X25519", "curveSM2MLKEM768", "MLKEM1024X448", "SecP384r1MLKEM768",
    ).associateBy { it.lowercase() }

    /** The registry's spelling of [written], whatever its letter case; any other name as it is. */
    public fun name(written: String): String = IANA[written.lowercase()] ?: written

    /** [written] is a registry name in the registry's spelling. */
    public fun isKnown(written: String): Boolean = IANA[written.lowercase()] == written
}
