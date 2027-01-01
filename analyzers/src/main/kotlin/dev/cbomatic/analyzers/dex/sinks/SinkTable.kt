package dev.cbomatic.analyzers.dex.sinks

/** Parameter sensitivity (§5.1.4): SECRET values never leave the analyzer (§5.5). */
public enum class Sensitivity { SECRET, PUBLIC, PARAM }

/** One row of the v0.1 sink table (§5.1.4): the API, what is taken from it, and the sensitivity of its key argument. */
public data class SinkRow(val id: String, val owners: List<String>, val methods: List<String>, val keyArg: Sensitivity)

/** The v0.1 sinks (§5.1.4) and the JCA types the rules use. Not tunable data: these are API names. */
public object SinkTable {
    public const val CIPHER: String = "Ljavax/crypto/Cipher;"
    public const val SIGNATURE: String = "Ljava/security/Signature;"
    public const val KPG: String = "Ljava/security/KeyPairGenerator;"
    public const val KEYGEN: String = "Ljavax/crypto/KeyGenerator;"
    public const val KEY_AGREEMENT: String = "Ljavax/crypto/KeyAgreement;"
    public const val MAC: String = "Ljavax/crypto/Mac;"
    public const val DIGEST: String = "Ljava/security/MessageDigest;"
    public const val SKF: String = "Ljavax/crypto/SecretKeyFactory;"
    public const val KEM: String = "Ljavax/crypto/KEM;"
    public const val KEM_ENCAPSULATOR: String = "Ljavax/crypto/KEM\$Encapsulator;"
    public const val KEM_DECAPSULATOR: String = "Ljavax/crypto/KEM\$Decapsulator;"
    public const val KDF: String = "Ljavax/crypto/KDF;"
    public const val ALGORITHM_PARAMETER_GENERATOR: String = "Ljava/security/AlgorithmParameterGenerator;"
    public const val KEY_FACTORY: String = "Ljava/security/KeyFactory;"
    public const val KEYSTORE: String = "Ljava/security/KeyStore;"
    public const val SECURE_RANDOM: String = "Ljava/security/SecureRandom;"
    public const val SSL_CONTEXT: String = "Ljavax/net/ssl/SSLContext;"
    public const val CERT_FACTORY: String = "Ljava/security/cert/CertificateFactory;"
    public const val KGPS_BUILDER: String = "Landroid/security/keystore/KeyGenParameterSpec\$Builder;"
    /** The Keystore builder of Android 4.3 to 5.1, still in old libraries (F02c). */
    public const val KPGS_OLD_BUILDER: String = "Landroid/security/KeyPairGeneratorSpec\$Builder;"
    public const val SECRET_KEY_SPEC: String = "Ljavax/crypto/spec/SecretKeySpec;"
    public const val IV_SPEC: String = "Ljavax/crypto/spec/IvParameterSpec;"
    public const val GCM_SPEC: String = "Ljavax/crypto/spec/GCMParameterSpec;"
    public const val OAEP_SPEC: String = "Ljavax/crypto/spec/OAEPParameterSpec;"
    public const val PBE_SPEC: String = "Ljavax/crypto/spec/PBEKeySpec;"
    public const val X509_SPEC: String = "Ljava/security/spec/X509EncodedKeySpec;"
    public const val PKCS8_SPEC: String = "Ljava/security/spec/PKCS8EncodedKeySpec;"
    public const val EC_GEN_SPEC: String = "Ljava/security/spec/ECGenParameterSpec;"
    public const val RSA_GEN_SPEC: String = "Ljava/security/spec/RSAKeyGenParameterSpec;"
    public const val RSA_PUBLIC_SPEC: String = "Ljava/security/spec/RSAPublicKeySpec;"
    public const val RSA_PRIVATE_SPEC: String = "Ljava/security/spec/RSAPrivateKeySpec;"
    public const val RSA_PRIVATE_CRT_SPEC: String = "Ljava/security/spec/RSAPrivateCrtKeySpec;"
    /** Not tracked: only the class is read, never a number of it (F02l). */
    public const val EC_PUBLIC_SPEC: String = "Ljava/security/spec/ECPublicKeySpec;"
    public const val EC_PRIVATE_SPEC: String = "Ljava/security/spec/ECPrivateKeySpec;"
    /** Not a sink and not tracked by itself: a constant RSA modulus is one of these (F02c). */
    public const val BIG_INTEGER: String = "Ljava/math/BigInteger;"
    public const val BYTE_INPUT: String = "Ljava/io/ByteArrayInputStream;"
    public const val TINK_TEMPLATES: String = "Lcom/google/crypto/tink/KeyTemplates;"
    public const val SSL_PARAMETERS: String = "Ljavax/net/ssl/SSLParameters;"
    public const val SSL_SOCKET: String = "Ljavax/net/ssl/SSLSocket;"
    public const val SSL_ENGINE: String = "Ljavax/net/ssl/SSLEngine;"
    public const val SSL_SERVER_SOCKET: String = "Ljavax/net/ssl/SSLServerSocket;"

    /** Not a sink: its super-constructor arguments name a crypto provider (§5.8 structural fingerprinting). */
    public const val PROVIDER: String = "Ljava/security/Provider;"

    /** Not sinks: base64 decoders whose input string the material scan follows into a material sink (§5.5, P14b). */
    public const val BASE64: String = "Landroid/util/Base64;"
    public const val BASE64_DECODER: String = "Ljava/util/Base64\$Decoder;"
    public val DECODERS: Set<String> = setOf(BASE64, BASE64_DECODER)

    /** Types whose static `getInstance(alg[, provider])` is a sink (row 1, plus `SecureRandom` of row 6). */
    public val GET_INSTANCE: List<String> = listOf(CIPHER, SIGNATURE, KPG, KEYGEN, KEY_AGREEMENT, MAC, DIGEST, SKF, KEY_FACTORY, KEYSTORE, SECURE_RANDOM, KEM, KDF, ALGORITHM_PARAMETER_GENERATOR)

    public val ROWS: List<SinkRow> = listOf(
        SinkRow("getInstance", GET_INSTANCE, listOf("getInstance"), Sensitivity.PARAM),
        SinkRow("keyGenParameterSpec", listOf(KGPS_BUILDER), listOf("<init>", "set*", "build"), Sensitivity.PARAM),
        SinkRow("secretKeySpec", listOf(SECRET_KEY_SPEC), listOf("<init>"), Sensitivity.SECRET),
        SinkRow("ivGcm", listOf(IV_SPEC, GCM_SPEC), listOf("<init>"), Sensitivity.PARAM),
        SinkRow("pbe", listOf(PBE_SPEC), listOf("<init>"), Sensitivity.SECRET),
        SinkRow("secureRandom", listOf(SECURE_RANDOM), listOf("getInstance", "<init>", "setSeed"), Sensitivity.SECRET),
        SinkRow("keyStoreLoad", listOf(KEYSTORE), listOf("load"), Sensitivity.SECRET),
        SinkRow("tls", listOf(SSL_CONTEXT, SSL_PARAMETERS, SSL_SOCKET, SSL_ENGINE, SSL_SERVER_SOCKET),
            listOf("getInstance", "init", "setProtocols", "setCipherSuites", "setEnabledProtocols", "setEnabledCipherSuites", "setNamedGroups"), Sensitivity.PARAM),
        SinkRow("material", listOf(X509_SPEC, PKCS8_SPEC, CERT_FACTORY), listOf("<init>", "generateCertificate"), Sensitivity.SECRET),
        SinkRow("tink", listOf(TINK_TEMPLATES), listOf("get"), Sensitivity.PARAM),
        SinkRow("digestAsKdf", listOf(DIGEST), listOf("digest"), Sensitivity.SECRET),
    )

    /** Every type the sink rules read; methods calling one of them get constant tracking (P07 owner decision 6). */
    public val TRACKED: Set<String> = (GET_INSTANCE + ROWS.flatMap { it.owners } + listOf(
        SSL_CONTEXT, CERT_FACTORY, EC_GEN_SPEC, RSA_GEN_SPEC, BYTE_INPUT, OAEP_SPEC, KGPS_BUILDER, KEY_FACTORY, PROVIDER,
        RSA_PUBLIC_SPEC, RSA_PRIVATE_SPEC, RSA_PRIVATE_CRT_SPEC, KPGS_OLD_BUILDER,
    ) + DECODERS).toSet()

    /** `Ljavax/crypto/Cipher;` → `Cipher`. */
    public fun simpleName(type: String): String = type.removePrefix("L").removeSuffix(";").substringAfterLast('/').substringAfterLast('$')
}
