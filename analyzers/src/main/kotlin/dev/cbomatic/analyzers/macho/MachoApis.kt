package dev.cbomatic.analyzers.macho

import dev.cbomatic.api.ArgValue
import java.util.Locale
import java.util.SortedMap

/** The libraries whose names the table knows. */
internal enum class MachoLibrary {
    SYSTEM, SECURITY, CRYPTOKIT, OPENSSL;

    companion object {
        private val opensslNames = setOf("openssl", "boringssl", "crypto", "ssl")

        /** Apple's libraries by their place in the system, OpenSSL and BoringSSL by the file name; null for any other one. */
        fun of(path: String): MachoLibrary? = when {
            path.startsWith("/usr/lib/libSystem.") -> SYSTEM
            path.startsWith("/System/Library/Frameworks/Security.framework/") -> SECURITY
            path.startsWith("/System/Library/Frameworks/CryptoKit.framework/") -> CRYPTOKIT
            else -> {
                val file = path.substringAfterLast('/')
                // libcrypto.3.dylib, but not a framework with a dot in its name.
                val name = if (file.endsWith(".dylib")) file.removePrefix("lib").substringBefore('.') else file
                OPENSSL.takeIf { name.lowercase(Locale.ROOT) in opensslNames }
            }
        }
    }
}

/** One row: a function, or the start of the mangled names of a Swift type, and only what this name proves. */
internal class MachoApi(
    val api: String,
    val library: MachoLibrary,
    /** Null when the algorithm is an argument of the call. */
    val algorithm: String?,
    val params: SortedMap<String, ArgValue>,
    /** The page that says what the function does. */
    val source: String,
    /** The mangled name was built by the rules of Swift; none of our files has it. */
    val derived: Boolean = false,
)

/** What the names of imported functions prove (I03e). No key size, mode or purpose that is not in the name. */
internal object MachoApis {
    private const val CC = "https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/"
    private const val APPLE = "https://developer.apple.com/documentation/"
    private const val OPENSSL = "https://docs.openssl.org/3.0/man3/"
    private const val SWIFT = "_\$s9CryptoKit"

    private val functions = HashMap<String, MachoApi>()
    private val types = ArrayList<Pair<String, MachoApi>>()

    val rows: List<MachoApi> get() = functions.values + types.map { it.second }

    init {
        commonCrypto()
        security()
        cryptoKit()
        openSsl()
    }

    /** The row of the imported [name] in [library]; null for the library looks in all of them. */
    fun row(name: String, library: MachoLibrary?): MachoApi? {
        val row = functions[name] ?: if (name.startsWith(SWIFT)) types.firstOrNull { name.startsWith(it.first) }?.second else null
        return row?.takeIf { library == null || it.library == library }
    }

    private val helpers = setOf(
        "_CCCryptorUpdate", "_CCCryptorFinal", "_CCCryptorRelease", "_CCCryptorReset", "_CCCryptorGetOutputLength",
        "_CCHmacUpdate", "_CCHmacFinal", "_CCRandomGenerateBytes", "_SecRandomCopyBytes", "_RAND_bytes",
    )
    private val steps = Regex("_(CC_)?(MD[245]|SHA\\d+|RIPEMD160)_(Update|Final)")

    /** A known step or helper of a crypto API that proves nothing by itself. */
    fun isHelper(name: String, library: MachoLibrary): Boolean =
        name in helpers || library == MachoLibrary.SECURITY && name.startsWith("_SecItem") || name.length < 32 && steps.matches(name)

    /** A constant or a description of a type: linked as data, never called. */
    fun isData(name: String): Boolean =
        name.startsWith("_kSec") || name.startsWith("_kCC") || name.startsWith("_\$s") && (name.endsWith("Mn") || name.endsWith("Mc"))

    /** A metadata accessor of CryptoKit: it gives the type, as generic code needs it, and does no cryptography. */
    fun isTypeLookup(name: String): Boolean = isSwift(name) && name.endsWith("Ma")

    fun isSwift(name: String): Boolean = name.startsWith(SWIFT)

    /** In a crypto library every name counts, in the others only those of its crypto part. */
    fun looksLikeCrypto(name: String, library: MachoLibrary): Boolean = when (library) {
        MachoLibrary.SYSTEM -> name.startsWith("_CC") && name.length > 3 && (name[3] == '_' || name[3] in 'A'..'Z')
        MachoLibrary.SECURITY -> name.startsWith("_Sec") || name.startsWith("_SSL")
        MachoLibrary.CRYPTOKIT, MachoLibrary.OPENSSL -> true
    }

    private fun const(vararg params: Pair<String, String>): SortedMap<String, ArgValue> =
        params.associate { (key, value) -> key to ArgValue.Const(value) }.toSortedMap()

    private fun unknown(vararg params: String): SortedMap<String, ArgValue> = params.associateWith { ArgValue.Runtime }.toSortedMap()

    private fun function(library: MachoLibrary, name: String, algorithm: String?, source: String, params: SortedMap<String, ArgValue> = const()) {
        check(functions.put("_$name", MachoApi(name, library, algorithm, params, source)) == null) { name }
    }

    private fun commonCrypto() {
        val hashes = listOf("MD2" to "MD2", "MD4" to "MD4", "MD5" to "MD5", "SHA1" to "SHA-1") + listOf(224, 256, 384, 512).map { "SHA$it" to "SHA-$it" }
        for ((name, hash) in hashes) for (step in listOf("", "_Init")) {
            function(MachoLibrary.SYSTEM, "CC_$name$step", hash, CC + if (name[0] == 'M') "CC_MD5.3cc.html" else "CC_SHA.3cc.html")
        }
        for (name in listOf("CCCrypt", "CCCryptorCreate", "CCCryptorCreateFromData")) function(MachoLibrary.SYSTEM, name, null, "${CC}CCCryptor.3cc.html")
        // Apple's archive has an older page without this one; the copy is of the page in Xcode.
        function(MachoLibrary.SYSTEM, "CCCryptorCreateWithMode", null, "https://keith.github.io/xcode-man-pages/CCCryptor.3cc.html")
        for (name in listOf("CCHmac", "CCHmacInit")) function(MachoLibrary.SYSTEM, name, null, "${CC}CCHmac.3cc.html")
        // The header: "Currently only PBKDF2 is available". There is no manual page.
        val header = "https://github.com/apple-oss-distributions/CommonCrypto/blob/main/include/CommonKeyDerivation.h"
        function(MachoLibrary.SYSTEM, "CCKeyDerivationPBKDF", "PBKDF2", header, unknown("digest", "iterations"))
    }

    /** The algorithm is in a dictionary, in an argument or in the key. */
    private fun security() {
        for ((name, arguments) in listOf(
            "SecKeyCreateRandomKey" to 2, "SecKeyCreateWithData" to 3, "SecKeyGeneratePair" to 3, "SecKeyCreateSignature" to 4,
            "SecKeyVerifySignature" to 5, "SecKeyCreateEncryptedData" to 4, "SecKeyCreateDecryptedData" to 4,
            "SecKeyCopyKeyExchangeResult" to 5, "SecKeyRawSign" to 6, "SecKeyRawVerify" to 6, "SecKeyEncrypt" to 6, "SecKeyDecrypt" to 6,
        )) {
            function(MachoLibrary.SECURITY, name, null, "${APPLE}security/${name.lowercase(Locale.ROOT)}(${"_:".repeat(arguments)})")
        }
    }

    /**
     * Swift writes each type of a path as length, name and kind: `V` for a struct, `O` for an enum. Words that were in the
     * name before are shortened (`03ChaC4Poly` is ChaChaPoly). The kind closes the name, so SHA256 is not SHA256Digest.
     */
    private fun cryptoKit() {
        fun type(mangled: String, path: String, algorithm: String, params: SortedMap<String, ArgValue> = const(), derived: Boolean = false) {
            val source = "${APPLE}cryptokit/${path.lowercase(Locale.ROOT).replace('.', '/')}"
            types += SWIFT + mangled to MachoApi("CryptoKit.$path", MachoLibrary.CRYPTOKIT, algorithm, params, source, derived)
        }
        // The normaliser takes a mode only from a text of three parts (`Normaliser.transformation`), and gives AES-GCM without
        // a name the same form (`Normaliser.gcmSpec`). GCM has no padding, so this claims nothing.
        type("3AESO3GCMO", "AES.GCM", "AES/GCM/NoPadding")
        type("3AESO7KeyWrapO", "AES.KeyWrap", "AESWrap", derived = true)
        type("03ChaC4PolyO", "ChaChaPoly", "ChaCha20-Poly1305")
        for (bits in listOf(256, 384, 521)) {
            val curve = const("curve" to "P-$bits")
            type("4P${bits}O7SigningO", "P$bits.Signing", "ECDSA", curve)
            type("4P${bits}O12KeyAgreementO", "P$bits.KeyAgreement", "ECDH", curve, derived = true)
        }
        type("10Curve25519O7SigningO", "Curve25519.Signing", "Ed25519")
        type("10Curve25519O12KeyAgreementO", "Curve25519.KeyAgreement", "X25519")
        for (bits in listOf(256, 384, 512)) {
            type("6SHA${bits}V", "SHA$bits", "SHA-$bits")
            type("8SHA3_${bits}V", "SHA3_$bits", "SHA3-$bits", derived = true)
        }
        type("8InsecureO3MD5V", "Insecure.MD5", "MD5")
        type("8InsecureO4SHA1V", "Insecure.SHA1", "SHA-1")
        type("4HMACV", "HMAC", "HMAC", unknown("digest"))
        type("4HKDFV", "HKDF", "HKDF", unknown("digest"), derived = true)
        type("4HPKEO", "HPKE", "HPKE", derived = true)
        for ((name, algorithm) in listOf("MLKEM768" to "ML-KEM-768", "MLKEM1024" to "ML-KEM-1024", "MLDSA65" to "ML-DSA-65", "MLDSA87" to "ML-DSA-87")) {
            type("${name.length}${name}O", name, algorithm, derived = name.endsWith("1024") || name.endsWith("87"))
            type("13SecureEnclaveO${name.length}${name}O", "SecureEnclave.$name", algorithm, derived = true)
        }
        type("19XWingMLKEM768X25519O", "XWingMLKEM768X25519", "XWingMLKEM768X25519")
        type("13SecureEnclaveO4P256O7SigningO", "SecureEnclave.P256.Signing", "ECDSA", const("curve" to "P-256"), derived = true)
        type("13SecureEnclaveO4P256O12KeyAgreementO", "SecureEnclave.P256.KeyAgreement", "ECDH", const("curve" to "P-256"), derived = true)
    }

    private fun openSsl() {
        fun openssl(name: String, algorithm: String, page: String, params: SortedMap<String, ArgValue> = const()) =
            function(MachoLibrary.OPENSSL, name, algorithm, "$OPENSSL$page/", params)
        fun hash(name: String, algorithm: String, page: String) {
            openssl(name, algorithm, page)
            openssl("${name}_Init", algorithm, page)
        }
        for (name in listOf("MD2", "MD4", "MD5")) hash(name, name, "MD5")
        hash("RIPEMD160", "RIPEMD-160", "RIPEMD160_Init")
        for ((name, algorithm) in listOf("1" to "SHA-1", "224" to "SHA-224", "256" to "SHA-256", "384" to "SHA-384", "512" to "SHA-512")) {
            hash("SHA$name", algorithm, "SHA256_Init")
        }
        openssl("EVP_md2", "MD2", "EVP_md2")
        openssl("EVP_md4", "MD4", "EVP_md4")
        openssl("EVP_md5", "MD5", "EVP_md5")
        openssl("EVP_ripemd160", "RIPEMD-160", "EVP_ripemd160")
        openssl("EVP_sha1", "SHA-1", "EVP_sha1")
        for (bits in listOf("224", "256", "384", "512")) {
            openssl("EVP_sha$bits", "SHA-$bits", "EVP_sha224")
            openssl("EVP_sha3_$bits", "SHA3-$bits", "EVP_sha3_224")
        }
        for (bits in listOf("224", "256")) openssl("EVP_sha512_$bits", "SHA-512/$bits", "EVP_sha224")
        for (bits in listOf("128", "256")) openssl("EVP_shake$bits", "SHAKE$bits", "EVP_sha3_224")
        openssl("EVP_blake2b512", "BLAKE2b-512", "EVP_blake2b512")
        openssl("EVP_blake2s256", "BLAKE2s-256", "EVP_blake2b512")
        openssl("EVP_sm3", "SM3", "EVP_sm3")
        openssl("EVP_whirlpool", "WHIRLPOOL", "EVP_whirlpool")
        openssl("EVP_chacha20_poly1305", "ChaCha20-Poly1305", "EVP_chacha20")
        for (size in listOf("128", "192", "256")) {
            val page = "EVP_aes_128_gcm"
            // No padding is said: it can be set later. The normaliser drops a mode without one, so it stays a parameter.
            for (mode in listOf("cbc", "ccm", "cfb1", "cfb8", "cfb128", "ctr", "ecb", "gcm", "ocb", "ofb", "xts")) {
                if (mode == "xts" && size == "192") continue
                openssl("EVP_aes_${size}_$mode", "AES", page, const("keySize" to size, "mode" to mode.uppercase(Locale.ROOT)))
            }
            openssl("EVP_aes_${size}_wrap", "AESWrap", page, const("keySize" to size))
            openssl("EVP_aes_${size}_wrap_pad", "AESWrapPad", page, const("keySize" to size))
        }
    }
}
