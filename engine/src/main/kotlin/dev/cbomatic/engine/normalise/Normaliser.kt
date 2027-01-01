package dev.cbomatic.engine.normalise

import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.AndroidDefaults
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.ExperimentalCbomaticApi
import dev.cbomatic.api.Hndl
import dev.cbomatic.api.IdentityKeys
import dev.cbomatic.api.Taxonomy
import java.util.Locale

/** The API an algorithm string was passed to, from `AlgorithmUse.sinkApi` (`Cipher.getInstance` → [CIPHER]). */
public enum class Sink {
    CIPHER, SIGNATURE, KEY_PAIR_GENERATOR, KEY_GENERATOR, KEY_AGREEMENT, MAC, MESSAGE_DIGEST, SECRET_KEY_FACTORY,
    KEY_FACTORY, KEY_STORE, SECURE_RANDOM, KEM, KDF,

    /** A `GCMParameterSpec` that no `Cipher.init` consumed (TRI01-3): the text is the mode `GCM`. */
    GCM_SPEC,

    /** A cipher or PBKDF2 of a JavaScript library (H07): what is not in the parameters is not known, no platform default applies. */
    SCRIPT, OTHER;

    public companion object {
        private val byType = mapOf(
            "GCMParameterSpec" to GCM_SPEC,
            "Cipher" to CIPHER, "Signature" to SIGNATURE, "KeyPairGenerator" to KEY_PAIR_GENERATOR, "KeyGenerator" to KEY_GENERATOR,
            "KeyAgreement" to KEY_AGREEMENT, "Mac" to MAC, "MessageDigest" to MESSAGE_DIGEST, "SecretKeyFactory" to SECRET_KEY_FACTORY,
            "KeyFactory" to KEY_FACTORY, "KeyStore" to KEY_STORE, "SecureRandom" to SECURE_RANDOM, "KEM" to KEM, "KDF" to KDF,
        )

        /** The names of `HbcCallRules`, as the libraries document them. */
        private val byScriptName: Map<String, Sink> = buildMap {
            for (cipher in listOf("AES", "DES", "TripleDES", "RC4", "RC4Drop", "Rabbit", "Blowfish")) {
                for (method in listOf("encrypt", "decrypt")) put("CryptoJS.$cipher.$method", SCRIPT)
            }
            for (hash in listOf("MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512", "RIPEMD160")) {
                put("CryptoJS.$hash", MESSAGE_DIGEST)
                put("CryptoJS.Hmac$hash", MAC)
            }
            for (name in listOf("CryptoJS.PBKDF2", "forge.pkcs5.pbkdf2", "forge.cipher.createCipher", "forge.cipher.createDecipher")) put(name, SCRIPT)
            for (name in listOf("encrypt", "encryptOAEP")) put("JSEncrypt.$name", SCRIPT)
            put("forge.pki.rsa.generateKeyPair", KEY_PAIR_GENERATOR)
            for (name in listOf("getKey", "getPublicKey", "getPublicKeyB64", "getPrivateKey", "getPrivateKeyB64")) put("JSEncrypt.$name", KEY_PAIR_GENERATOR)
        }

        public fun of(sinkApi: String): Sink = byScriptName[sinkApi] ?: byType[sinkApi.substringBefore('.')] ?: OTHER
    }
}

/**
 * Maps JCA strings to CycloneDX 1.7 fields and the internal taxonomy (DESIGN §5.2, Appendix A.14). Encodings
 * (Base64, Hex, CRC32, Adler32) are never assets. An unknown string is kept verbatim in [AlgorithmProps.raw] with base
 * `UNKNOWN`. `nistQuantumSecurityLevel` and OIDs come from the A.14 tables only; `functions` are only the observed ones.
 * Platform defaults (bare `AES`, bare `RSA`, the OAEP MGF1 digest) come from [android] (`defaults.yaml`, M0-09).
 */
@OptIn(ExperimentalCbomaticApi::class)
public class Normaliser(private val registry: Registry, private val android: AndroidDefaults) {

    /**
     * The algorithm assets of one use: one per possible value (§5.1.2), none for an encoding or a key-store type.
     * A runtime-determined algorithm gives one `UNKNOWN` asset with raw text `runtime`.
     */
    public fun normalise(use: AlgorithmUse): List<AlgorithmProps> {
        val sink = Sink.of(use.sinkApi)
        // KeyStore.getInstance names a key-store type (AndroidKeyStore, BKS, PKCS12), not an algorithm.
        if (sink == Sink.KEY_STORE) return emptyList()
        // M0-09 F3: a bare "RSA" means no padding when Android picks the provider, or BC is named.
        val androidProvider = use.provider == null || (use.provider as? ArgValue.Const)?.v.equals("BC", ignoreCase = true)
        val ctx = Context.of(use.params, sink).copy(androidProvider = androidProvider)
        val raws: List<String?> = when (val a = use.rawAlgorithm) {
            is ArgValue.Const -> listOf(a.v)
            is ArgValue.Possible -> a.values.map { it.v }
            ArgValue.Runtime, is ArgValue.Secret -> listOf(null)
        }
        return raws.mapNotNull { raw ->
            val alg = if (raw == null) unknown(sink) else parse(raw, ctx) ?: return@mapNotNull null
            props(raw ?: RUNTIME, alg, use, ctx)
        }.distinct()
    }

    /** The parsed form of one algorithm string, or null for an encoding (no asset). */
    internal fun parse(text: String, ctx: Context): Alg? {
        val u = text.trim().uppercase(Locale.ROOT)
        if (u in ENCODINGS) return null
        Digest.parse(u)?.let { return hash(it) }
        return when {
            ctx.sink == Sink.GCM_SPEC && u == "GCM" -> gcmSpec(ctx)
            ctx.sink == Sink.SECURE_RANDOM -> rng(u)
            ctx.sink == Sink.SCRIPT -> script(u, ctx)
            u.startsWith("PBKDF2WITHHMAC") -> pbkdf2(u)
            u.startsWith("PBEWITH") -> pbe(u)
            u.startsWith("HMAC") -> hmac(u, ctx)
            u.startsWith("HKDF") -> hkdf(u)
            u == "RSASSA-PSS" -> rsaPss(null, ctx, runtime = true)
            SIGNATURE.matches(u) -> signature(u, ctx)
            '/' in u -> transformation(u, ctx)
            else -> single(u, ctx)
        } ?: unknown(ctx.sink)
    }

    // ---- symmetric ciphers ----

    private fun transformation(u: String, ctx: Context): Alg? {
        val parts = u.split('/')
        if (parts.size != 3) return null
        val (alg, mode, padding) = parts
        return when {
            alg == "RSA" -> rsaCipher(padding, ctx)
            alg == "CHACHA20" && mode == "POLY1305" -> chachaPoly()
            alg == "CHACHA20" && mode == "NONE" -> chacha()
            alg == "ECIES" -> ecies(ctx)
            else -> symmetric(alg, mode, padding, ctx)
        }
    }

    /**
     * A standalone `GCMParameterSpec` (TRI01-3): AES-GCM when the DEX pass saw an AES key or name in the same method
     * (`cipher=AES`), else the mode alone: base `UNKNOWN`, primitive `ae`, mode `gcm`, cipher not known.
     */
    private fun gcmSpec(ctx: Context): Alg? =
        if (ctx.cipher == "AES") symmetric("AES", "GCM", "NOPADDING", ctx) else Alg("UNKNOWN", Primitive.AE, Taxonomy.SYM, mode = Mode.GCM.cdx)

    /** [Sink.SCRIPT]: a cipher name with `mode` and `padding` as parameters if they are known, `RSA`, or PBKDF2. */
    private fun script(u: String, ctx: Context): Alg? = when {
        u == "RSA" -> rsaCipher(ctx.padding?.uppercase(Locale.ROOT) ?: return null, ctx)
        u == "PBKDF2" -> Alg("PBKDF2", Primitive.KDF, Taxonomy.KDF, family = "PBKDF2", name = "PBKDF2", oid = ValueTable.PBKDF2)
        u.startsWith("PBKDF2WITHHMAC") -> pbkdf2(u)
        // Not in the base list of A.14.
        u == "RABBIT" -> Alg("UNKNOWN", Primitive.STREAM, Taxonomy.OTHER, family = "RABBIT", name = "Rabbit", keySize = ctx.keySize)
        ctx.mode == null -> symmetricKey(u, ctx)
        else -> symmetric(u, ctx.mode.uppercase(Locale.ROOT), ctx.padding?.uppercase(Locale.ROOT) ?: "NOPADDING", ctx)
    }

    /** A bare cipher name on the `Cipher` sink: Android fills in mode and padding (§5.1.5, M0 F3). */
    private fun bareCipher(alg: String, ctx: Context): Alg? {
        val default = android.cipher[alg]
        val mode = ctx.mode ?: default?.mode
        val padding = ctx.padding ?: default?.padding
        val flags = setOfNotNull(default?.flag)
        return when {
            // A.14: bare RSA → no family, PROVIDER_DEFAULT_PADDING; raw on Android, else the padding is omitted.
            alg == "RSA" -> rsaKey(ctx, Primitive.PKE).copy(padding = "raw".takeIf { ctx.androidProvider }, flags = flags + AlgFlag.PROVIDER_DEFAULT_PADDING)
            mode != null && padding != null -> symmetric(alg, mode.uppercase(Locale.ROOT), padding.uppercase(Locale.ROOT), ctx)?.let { it.copy(flags = it.flags + flags) }
            else -> symmetricKey(alg, ctx)
        }
    }

    private fun symmetric(algToken: String, modeToken: String, paddingToken: String, ctx: Context): Alg? {
        val cipher = SymCipher.of(algToken) ?: return null
        if (cipher == SymCipher.AES_WRAP || cipher == SymCipher.AES_WRAP_PAD) return keyWrap(cipher, algToken, ctx)
        if (cipher.stream) return rc4(ctx)
        val keySize = cipher.keySize(algToken, ctx.keySize)
        if (cipher == SymCipher.AES && (modeToken == "KW" || modeToken == "KWP")) {
            return keyWrap(if (modeToken == "KW") SymCipher.AES_WRAP else SymCipher.AES_WRAP_PAD, algToken, ctx)
        }
        val m = Mode.of(modeToken)
        val primitive = if (cipher == SymCipher.AES && m.authenticated) Primitive.AE else Primitive.BLOCK
        val padding = when (paddingToken) {
            "NOPADDING" -> null
            "PKCS5PADDING", "PKCS7PADDING" -> if (cipher.blockBytes == AES_BLOCK) "pkcs7" else "pkcs5"
            else -> "other"
        }
        val name = when (cipher) {
            SymCipher.AES -> join("AES", keySize?.toString(), m.registryName)
            SymCipher.DES -> join("DES", null, m.registryName)
            SymCipher.DESEDE -> join("3DES", keySize?.toString(), m.registryName)
            SymCipher.BLOWFISH -> join("Blowfish", null, m.registryName)
            SymCipher.RC2 -> join("RC2", null, m.registryName)
            else -> null
        }
        return symBase(cipher, keySize).copy(
            name = name,
            primitive = primitive,
            mode = m.cdx,
            padding = padding,
            oid = when (cipher) {
                SymCipher.AES -> ValueTable.aesOid(keySize, m.cdx)
                SymCipher.DES -> if (m.cdx == "cbc") ValueTable.DES_CBC else null
                SymCipher.DESEDE -> if (m.cdx == "cbc") ValueTable.DES_EDE3_CBC else null
                else -> null
            },
        )
    }

    /** A symmetric key without a mode (KeyGenerator, SecretKeyFactory, bare cipher name without a default). */
    private fun symmetricKey(algToken: String, ctx: Context): Alg? {
        val cipher = SymCipher.of(algToken) ?: return null
        if (cipher == SymCipher.AES_WRAP || cipher == SymCipher.AES_WRAP_PAD) return keyWrap(cipher, algToken, ctx)
        if (cipher.stream) return rc4(ctx)
        val keySize = cipher.keySize(algToken, ctx.keySize)
        val name = when (cipher) {
            SymCipher.AES -> join("AES", keySize?.toString())
            SymCipher.DES -> "DES"
            SymCipher.DESEDE -> join("3DES", keySize?.toString())
            SymCipher.BLOWFISH -> "Blowfish"
            SymCipher.RC2 -> "RC2"
            else -> null
        }
        return symBase(cipher, keySize).copy(name = name, primitive = Primitive.BLOCK)
    }

    private fun symBase(cipher: SymCipher, keySize: Int?): Alg = when (cipher) {
        SymCipher.AES -> Alg("AES", Primitive.BLOCK, Taxonomy.SYM, family = "AES", keySize = keySize, classicalLevel = keySize?.takeIf { ValueTable.aesQuantum(it) != null }, nistQLevel = ValueTable.aesQuantum(keySize))
        SymCipher.DES -> Alg("DES", Primitive.BLOCK, Taxonomy.SYM, family = "DES", keySize = DES_BITS, classicalLevel = DES_BITS, nistQLevel = 0)
        SymCipher.DESEDE -> Alg("DESEDE", Primitive.BLOCK, Taxonomy.SYM, family = "3DES", keySize = keySize, classicalLevel = ValueTable.desedeClassical(keySize), nistQLevel = 0)
        SymCipher.BLOWFISH -> Alg("BLOWFISH", Primitive.BLOCK, Taxonomy.SYM, family = "Blowfish", keySize = keySize, nistQLevel = 0)
        SymCipher.RC2 -> Alg("RC2", Primitive.BLOCK, Taxonomy.SYM, family = "RC2", keySize = keySize)
        else -> Alg(cipher.base, Primitive.BLOCK, Taxonomy.SYM, keySize = keySize)
    }

    private fun keyWrap(cipher: SymCipher, algToken: String, ctx: Context): Alg {
        val keySize = SymCipher.AES.keySize(algToken, ctx.keySize)
        val suffix = if (cipher == SymCipher.AES_WRAP) "KW" else "KWP"
        return Alg(
            "AES", Primitive.KEY_WRAP, Taxonomy.SYM, family = "AES", name = join("AES", keySize?.toString(), suffix), keySize = keySize,
            classicalLevel = keySize?.takeIf { ValueTable.aesQuantum(it) != null }, nistQLevel = ValueTable.aesQuantum(keySize),
        )
    }

    private fun rc4(ctx: Context) = Alg("RC4", Primitive.STREAM, Taxonomy.SYM, family = "RC4", name = join("RC4", ctx.keySize?.toString()), keySize = ctx.keySize)

    private fun chachaPoly() = Alg(
        "CHACHA20", Primitive.AE, Taxonomy.SYM, family = "ChaCha20", name = "ChaCha20-Poly1305", keySize = CHACHA_BITS,
        oid = ValueTable.CHACHA20_POLY1305, classicalLevel = CHACHA_BITS, nistQLevel = CHACHA_QUANTUM,
    )

    private fun chacha() = Alg("CHACHA20", Primitive.STREAM, Taxonomy.SYM, family = "ChaCha20", name = "ChaCha20", keySize = CHACHA_BITS)

    // ---- RSA ----

    /** A.14 RSA padding table, `Cipher` transformations. "ECB"/"NONE" never set `mode`. */
    private fun rsaCipher(padding: String, ctx: Context): Alg {
        val base = rsaKey(ctx, Primitive.PKE)
        val len = ctx.keySize?.toString()
        return when {
            padding == "PKCS1PADDING" -> base.copy(family = "RSAES-PKCS1", padding = "pkcs1v15", name = join("RSA-PKCS1-1.5", len) + sizeList(ctx))
            padding == "NOPADDING" -> base.copy(padding = "raw")
            padding == "OAEPPADDING" -> oaep(base, Digest.SHA1.canonical, Digest.SHA1.canonical, default = false, ctx)
            OAEP.matches(padding) -> {
                val d = OAEP.matchEntire(padding)?.groupValues?.get(1)?.let { Digest.parse(it) }
                    ?: return base.copy(family = "RSAES-OAEP", padding = "oaep", oid = ValueTable.RSA_OAEP, name = join("RSA-OAEP", len) + sizeList(ctx))
                when {
                    ctx.mgfDigest != null -> oaep(base, d.canonical, ctx.mgfDigest, default = ctx.mgf1Default, ctx)
                    // M0-09 F2: without an OAEPParameterSpec Android uses the OAEP digest for MGF1 too.
                    else -> oaep(base, d.canonical, if (android.oaepMgf1SameAsOaep) d.canonical else Digest.SHA1.canonical, default = true, ctx)
                }
            }
            else -> base.copy(padding = "other")
        }
    }

    private fun oaep(base: Alg, digest: String, mgf: String, default: Boolean, ctx: Context): Alg {
        // An OAEPParameterSpec that is not tracked (v0.1) makes both digests runtime (§5.1.4, A.14 last row).
        val (d, m) = if (ctx.digestRuntime) RUNTIME to RUNTIME else digest to mgf
        val len = ctx.keySize?.toString()
        val name = (if (d == RUNTIME) join("RSA-OAEP", len) else join("RSA-OAEP", d, "MGF1", m, len)) + sizeList(ctx)
        return base.copy(
            family = "RSAES-OAEP", padding = "oaep", digest = d, mgfDigest = m, oid = ValueTable.RSA_OAEP, name = name,
            properties = base.properties + if (default && d != RUNTIME) mapOf(MGF1_DEFAULT to "true") else emptyMap(),
        )
    }

    private fun rsaPss(digest: Digest?, ctx: Context, runtime: Boolean): Alg {
        val d = if (runtime) RUNTIME else digest?.canonical
        val len = ctx.keySize?.toString()
        val key = rsaKey(ctx, Primitive.SIGNATURE)
        return key.copy(
            family = "RSASSA-PSS", padding = "other", digest = d, mgfDigest = d, oid = ValueTable.RSA_PSS,
            name = (if (runtime || d == null) join("RSA-PSS", len) else join("RSA-PSS", d, "MGF1", d, len)) + sizeList(ctx),
            properties = key.properties + (PADDING to "pss"),
        )
    }

    /** ` (1024 or 2048)` behind the name of an RSA use whose key may have several sizes. */
    private fun sizeList(ctx: Context): String = ctx.keySizes?.let { " (${it.replace(",", " or ")})" }.orEmpty()

    /** RSA without a decidable family: named `RSA-<len>` (§5.2). */
    private fun rsaKey(ctx: Context, primitive: String) = Alg(
        "RSA", primitive, Taxonomy.RSA, name = ctx.keySizes?.let { "RSA (${it.replace(",", " or ")})" } ?: join("RSA", ctx.keySize?.toString()), keySize = ctx.keySize,
        oid = ValueTable.RSA_ENCRYPTION, classicalLevel = ValueTable.rsaClassical(ctx.keySize), nistQLevel = 0,
        properties = ctx.keySizes?.let { mapOf(IdentityKeys.KEY_SIZES to it) }.orEmpty(),
    )

    // ---- signatures ----

    private fun signature(u: String, ctx: Context): Alg? {
        val m = SIGNATURE.matchEntire(u) ?: return null
        val digestText = m.groupValues[1]
        val digest = Digest.parse(digestText)
        if (digest == null && digestText != "NONE") return null
        val d = digest?.canonical
        return when (val keyAlg = m.groupValues[2]) {
            "RSA" -> rsaKey(ctx, Primitive.SIGNATURE).copy(
                family = "RSASSA-PKCS1", padding = "pkcs1v15", digest = d,
                oid = digest?.let { ValueTable.rsaSignatureOids[it] } ?: ValueTable.RSA_ENCRYPTION,
                name = join("RSA-PKCS1-1.5", d, ctx.keySize?.toString()) + sizeList(ctx),
            )
            "RSA/PSS", "RSAANDMGF1" -> rsaPss(digest, ctx, runtime = false)
            "ECDSA", "ECDSAINP1363FORMAT" -> {
                val curve = ctx.curve()
                ecBase("ECDSA", curve, ctx).copy(
                    family = "ECDSA", primitive = Primitive.SIGNATURE, digest = d,
                    oid = digest?.let { ValueTable.ecdsaOids[it] },
                    name = join("ECDSA", curve?.short, d),
                    properties = if (keyAlg == "ECDSAINP1363FORMAT") mapOf(ENCODING to "p1363") else emptyMap(),
                )
            }
            "DSA" -> dsa(ctx).copy(digest = d, name = join("DSA", ctx.keySize?.toString(), d))
            else -> null
        }
    }

    private fun dsa(ctx: Context) = Alg(
        "DSA", Primitive.SIGNATURE, Taxonomy.DSA, family = "DSA", name = join("DSA", ctx.keySize?.toString()), keySize = ctx.keySize,
        oid = ValueTable.DSA, classicalLevel = ValueTable.rsaClassical(ctx.keySize), nistQLevel = 0,
    )

    // ---- single tokens: keys, agreements, PQC ----

    private fun single(u: String, ctx: Context): Alg? {
        if (ctx.sink == Sink.CIPHER && SymCipher.of(u) != null || ctx.sink == Sink.CIPHER && u == "RSA") return bareCipher(u, ctx)
        SymCipher.of(u)?.let { return symmetricKey(u, ctx) }
        val curve = ctx.curve()
        return when (u) {
            "RSA" -> rsaKey(ctx, Primitive.OTHER)
            "EC" -> ecBase("EC", curve, ctx).copy(name = join("EC", curve?.short), oid = ValueTable.EC_PUBLIC_KEY)
            "ECDSA" -> ecBase("ECDSA", curve, ctx).copy(family = "ECDSA", primitive = Primitive.SIGNATURE, name = join("ECDSA", curve?.short), oid = ValueTable.EC_PUBLIC_KEY)
            "ECDH", "ECDHC" -> ecBase("ECDH", curve, ctx).copy(family = "ECDH", primitive = Primitive.KEY_AGREE, name = join("ECDH", curve?.short))
            "ECIES" -> ecies(ctx)
            "DSA" -> dsa(ctx)
            "DH", "DIFFIEHELLMAN" -> Alg("DH", Primitive.KEY_AGREE, Taxonomy.FFDH, family = "FFDH", keySize = ctx.keySize, nistQLevel = 0)
            "X25519" -> xdh("X25519", Curves.C25519)
            "X448" -> xdh("X448", Curves.C448)
            "XDH" -> when (curve) {
                Curves.C25519 -> xdh("XDH", Curves.C25519)
                Curves.C448 -> xdh("XDH", Curves.C448)
                else -> Alg("XDH", Primitive.KEY_AGREE, Taxonomy.ECC, family = "ECDH", nistQLevel = 0)
            }
            "ED25519" -> eddsa("ED25519", Curves.C25519)
            "ED448" -> eddsa("ED448", Curves.C448)
            "EDDSA" -> when (curve) {
                Curves.C25519 -> eddsa("EDDSA", Curves.C25519)
                Curves.C448 -> eddsa("EDDSA", Curves.C448)
                else -> Alg("EDDSA", Primitive.SIGNATURE, Taxonomy.ECC, family = "EdDSA", nistQLevel = 0)
            }
            "CHACHA20-POLY1305" -> chachaPoly()
            "CHACHA20" -> chacha()
            "SCRYPT" -> Alg("SCRYPT", Primitive.KDF, Taxonomy.KDF, family = "scrypt", name = "scrypt")
            "ARGON2ID", "ARGON2I", "ARGON2D" -> Alg("ARGON2", Primitive.KDF, Taxonomy.KDF, family = "Argon2", name = "Argon2" + u.removePrefix("ARGON2").lowercase(Locale.ROOT))
            "ARGON2" -> Alg("ARGON2", Primitive.KDF, Taxonomy.KDF, family = "Argon2")
            else -> pqc(u)
        }
    }

    private fun ecBase(base: String, curve: Curve?, ctx: Context) = Alg(
        // A known curve decides the size, whatever size is set or assumed next to it (F02f).
        base, Primitive.OTHER, Taxonomy.ECC, keySize = if (curve != null) curve.bits else ctx.keySize, curve = curve?.registry,
        classicalLevel = curve?.classicalLevel, nistQLevel = 0,
        properties = if (curve == null && ctx.curveText != null) mapOf(RAW_CURVE to ctx.curveText) else emptyMap(),
    )

    private fun ecies(ctx: Context): Alg {
        val curve = ctx.curve()
        return ecBase("ECIES", curve, ctx).copy(family = "ECIES", primitive = Primitive.PKE, name = join("ECIES", curve?.short))
    }

    private fun xdh(base: String, curve: Curve) = Alg(
        base, Primitive.KEY_AGREE, Taxonomy.ECC, family = "ECDH", name = if (curve == Curves.C25519) "x25519" else "x448", curve = curve.registry,
        oid = if (curve == Curves.C25519) ValueTable.X25519 else ValueTable.X448, classicalLevel = curve.classicalLevel, nistQLevel = 0,
    )

    private fun eddsa(base: String, curve: Curve) = Alg(
        base, Primitive.SIGNATURE, Taxonomy.ECC, family = "EdDSA", name = if (curve == Curves.C25519) "Ed25519" else "Ed448", curve = curve.registry,
        oid = if (curve == Curves.C25519) ValueTable.ED25519 else ValueTable.ED448, classicalLevel = curve.classicalLevel, nistQLevel = 0,
    )

    private fun pqc(u: String): Alg? {
        PQC.matchEntire(u)?.let { m ->
            val kind = m.groupValues[1]
            val set = m.groupValues[2].ifEmpty { null }
            return if (kind == "KEM") {
                val row = set?.let { ValueTable.mlKem[it] }
                Alg("MLKEM", Primitive.KEM, Taxonomy.PQC, family = "ML-KEM", name = row?.let { "ML-KEM-$set" }, paramSet = set?.takeIf { row != null }, oid = row?.oid, nistQLevel = row?.quantum)
            } else {
                val row = set?.let { ValueTable.mlDsa[it] }
                Alg("MLDSA", Primitive.SIGNATURE, Taxonomy.PQC, family = "ML-DSA", name = row?.let { "ML-DSA-$set" }, paramSet = set?.takeIf { row != null }, oid = row?.oid, nistQLevel = row?.quantum)
            }
        }
        SLH_DSA.matchEntire(u)?.let { m ->
            val set = "${m.groupValues[1]}-${m.groupValues[2]}${m.groupValues[3].lowercase(Locale.ROOT)}"
            return Alg("SLHDSA", Primitive.SIGNATURE, Taxonomy.PQC, family = "SLH-DSA", name = "SLH-DSA-$set", paramSet = set)
        }
        if (u == "SLH-DSA" || u == "SLHDSA") return Alg("SLHDSA", Primitive.SIGNATURE, Taxonomy.PQC, family = "SLH-DSA")
        return null
    }

    // ---- digests, MACs, KDFs, RNGs ----

    private fun hash(d: Digest): Alg {
        val row = ValueTable.hashes[d]
        val family = when (d) {
            Digest.MD5 -> "MD5"
            Digest.SHA1 -> "SHA-1"
            Digest.SHA3_256, Digest.SHA3_384, Digest.SHA3_512 -> "SHA-3"
            else -> "SHA-2"
        }
        return Alg(d.base, Primitive.HASH, Taxonomy.HASH, family = family, name = d.canonical, oid = row?.oid, classicalLevel = row?.classical, nistQLevel = row?.quantum)
    }

    private fun hmac(u: String, ctx: Context): Alg? {
        val d = Digest.parse(u.removePrefix("HMAC").removePrefix("-")) ?: return null
        return Alg("HMAC", Primitive.MAC, Taxonomy.MAC, family = "HMAC", name = "HMAC-${d.canonical}", keySize = ctx.keySize, digest = d.canonical, oid = ValueTable.hmacOids[d])
    }

    private fun pbkdf2(u: String): Alg? {
        // Android's "PBKDF2WithHmacSHA1And8bit" is the same PRF with 8-bit password characters.
        val d = Digest.parse(u.removePrefix("PBKDF2WITHHMAC").removeSuffix("AND8BIT")) ?: return null
        return Alg("PBKDF2", Primitive.KDF, Taxonomy.KDF, family = "PBKDF2", name = "PBKDF2-${d.canonical}", digest = d.canonical, oid = ValueTable.PBKDF2)
    }

    /** `PBEWith<D>And<CIPHER>`: the scheme (PBES1, PBES2 or PKCS#12) is not decidable from the name; family omitted. */
    private fun pbe(u: String): Alg {
        val d = PBE.matchEntire(u)?.groupValues?.get(1)?.let { Digest.parse(it) }
        return Alg("PBE", Primitive.KDF, Taxonomy.KDF, digest = d?.canonical)
    }

    private fun hkdf(u: String): Alg? {
        val rest = u.removePrefix("HKDF").removePrefix("-").removePrefix("WITHHMAC")
        val d = if (rest.isEmpty()) null else Digest.parse(rest) ?: return null
        return Alg("HKDF", Primitive.KDF, Taxonomy.KDF, family = "HKDF", name = join("HKDF", d?.canonical), digest = d?.canonical)
    }

    private fun rng(u: String): Alg {
        val base = when {
            u == "SHA1PRNG" -> "SHA1PRNG"
            u.startsWith("NATIVEPRNG") -> "NATIVEPRNG"
            u.endsWith("DRBG") -> "DRBG"
            else -> "UNKNOWN"
        }
        return Alg(base, Primitive.DRBG, if (base == "UNKNOWN") Taxonomy.OTHER else Taxonomy.DRBG)
    }

    /** An unknown or runtime-determined algorithm; the primitive is what the sink implies, else `unknown`. */
    private fun unknown(sink: Sink) = Alg(
        "UNKNOWN",
        when (sink) {
            Sink.SIGNATURE -> Primitive.SIGNATURE
            Sink.MAC -> Primitive.MAC
            Sink.MESSAGE_DIGEST -> Primitive.HASH
            Sink.KEY_AGREEMENT -> Primitive.KEY_AGREE
            Sink.SECURE_RANDOM -> Primitive.DRBG
            Sink.KEM -> Primitive.KEM
            Sink.KDF -> Primitive.KDF
            else -> Primitive.UNKNOWN
        },
        Taxonomy.OTHER,
    )

    // ---- assembly ----

    private fun props(raw: String, alg: Alg, use: AlgorithmUse, ctx: Context): AlgorithmProps {
        // A family that cannot be decided is omitted; so is any family the 1.7.2 enum lacks.
        val family = alg.family?.takeIf { registry.family(it)?.inFamilyEnum == true }
        val functions = ctx.functions
        return AlgorithmProps(
            raw = raw,
            base = alg.base,
            registryName = alg.name,
            family = family,
            taxonomy = alg.taxonomy,
            primitive = alg.primitive,
            mode = alg.mode,
            padding = alg.padding,
            keySize = alg.keySize,
            paramSet = alg.paramSet,
            curve = alg.curve,
            digest = alg.digest,
            mgfDigest = alg.mgfDigest,
            tagLengthBits = ctx.tagLen,
            iterations = ctx.iterations,
            functions = functions,
            purpose = use.purpose,
            provider = (use.provider as? ArgValue.Const)?.v,
            oid = alg.oid,
            classicalLevel = alg.classicalLevel,
            nistQLevel = alg.nistQLevel,
            hndl = hndl(alg.primitive, functions),
            flags = (use.flags + alg.flags).distinct().sorted(),
            // An elliptic-curve asset with no size has no source for one (F02f).
            keySizeSource = ctx.keySizeSource?.takeIf { alg.keySize != null || alg.taxonomy != Taxonomy.ECC },
            properties = alg.properties.toSortedMap(),
        )
    }

    public companion object {
        public const val RUNTIME: String = "runtime"
        public const val MGF1_DEFAULT: String = "cbomatic:mgf1Default"
        public const val PADDING: String = "cbomatic:padding"
        public const val ENCODING: String = "cbomatic:encoding"
        public const val RAW_CURVE: String = "cbomatic:rawCurve"

        /** Encodings and checksums: never crypto assets (§5.2). */
        public val ENCODINGS: Set<String> = setOf("BASE64", "HEX", "CRC32", "CRC-32", "ADLER32", "ADLER-32")

        private const val AES_BLOCK = 16
        private const val DES_BITS = 56
        private const val CHACHA_BITS = 256
        private const val CHACHA_QUANTUM = 5

        private val SIGNATURE = Regex("^([A-Z0-9-]+(?:/256)?)WITH(RSA|RSA/PSS|RSAANDMGF1|ECDSA|ECDSAINP1363FORMAT|DSA)$")
        private val OAEP = Regex("^OAEPWITH(.+)ANDMGF1PADDING$")
        private val PBE = Regex("^PBEWITH(?:HMAC)?([A-Z0-9-]+?)AND.+$")
        private val PQC = Regex("^ML[-_]?(KEM|DSA)(?:[-_]?(\\d+))?$")
        private val SLH_DSA = Regex("^SLH[-_]?DSA-(SHA2|SHAKE)-(128|192|256)([SF])$")

        /**
         * `harvest-now-decrypt-later` exposure (§5.2): yes for key agreement, KEM and `pke` with observed encrypt/wrap;
         * no for a verify-only signature; unknown otherwise. TLS key exchange is set on protocol assets (P11).
         */
        public fun hndl(primitive: String, functions: List<String>): Hndl = when {
            primitive == Primitive.KEY_AGREE || primitive == Primitive.KEM -> Hndl.YES
            primitive == Primitive.PKE && functions.any { it == "encrypt" || it == "wrap" } -> Hndl.YES
            primitive == Primitive.SIGNATURE && functions.isNotEmpty() && functions.all { it == "verify" } -> Hndl.NO
            else -> Hndl.UNKNOWN
        }

        /**
         * CycloneDX `cryptoFunctions` for the observed internal functions: `wrap`/`unwrap` (Cipher WRAP_MODE/UNWRAP_MODE)
         * have no 1.7 value and are written as `encrypt`/`decrypt`. Sorted and distinct.
         */
        public fun cryptoFunctions(functions: List<String>): List<String> = functions.map {
            when (it) {
                "wrap" -> "encrypt"
                "unwrap" -> "decrypt"
                else -> it
            }
        }.distinct().sorted()

        private fun join(vararg parts: String?): String = parts.filterNotNull().joinToString("-")
    }
}

/** CycloneDX 1.7 primitive values used by the normaliser. */
internal object Primitive {
    const val AE = "ae"
    const val BLOCK = "block-cipher"
    const val STREAM = "stream-cipher"
    const val KEY_WRAP = "key-wrap"
    const val PKE = "pke"
    const val SIGNATURE = "signature"
    const val HASH = "hash"
    const val MAC = "mac"
    const val KDF = "kdf"
    const val KEY_AGREE = "key-agree"
    const val KEM = "kem"
    const val DRBG = "drbg"
    const val OTHER = "other"
    const val UNKNOWN = "unknown"
}

/** The parsed form of one algorithm string; `name` is the component name (registry pattern, or `RSA-2048` / `EC-P-256`). */
internal data class Alg(
    val base: String,
    val primitive: String,
    val taxonomy: Taxonomy,
    val family: String? = null,
    val name: String? = null,
    val mode: String? = null,
    val padding: String? = null,
    val keySize: Int? = null,
    val paramSet: String? = null,
    val curve: String? = null,
    val digest: String? = null,
    val mgfDigest: String? = null,
    val oid: String? = null,
    val classicalLevel: Int? = null,
    val nistQLevel: Int? = null,
    val properties: Map<String, String> = emptyMap(),
    val flags: Set<AlgFlag> = emptySet(),
)

/** What the DEX pass resolved next to the algorithm string (`AlgorithmUse.params`). */
internal data class Context(
    val sink: Sink,
    val keySize: Int? = null,
    /** More than one possible RSA size, `1024,4096` or `1024,unknown` (F02a). */
    val keySizes: String? = null,
    /** No provider is named, or BC: the platform's own defaults apply. */
    val androidProvider: Boolean = true,
    val keySizeSource: String? = null,
    val curveText: String? = null,
    /** The code names a curve or a spec that cannot be read. */
    val curveUnread: Boolean = false,
    val mode: String? = null,
    val padding: String? = null,
    val digestRuntime: Boolean = false,
    val mgfDigest: String? = null,
    val mgf1Default: Boolean = false,
    val tagLen: Int? = null,
    val iterations: Int? = null,
    val functions: List<String> = emptyList(),
    /** The cipher next to a standalone `GCMParameterSpec` (`AES`), else null (TRI01-3). */
    val cipher: String? = null,
) {
    /**
     * The named curve from the parameters, or the NIST curve of an EC key size. 256 bits next to a curve that cannot be
     * read name none: Android gives ed25519 and x25519 the same size (F02f).
     */
    fun curve(): Curve? = when {
        curveText != null -> Curves.of(curveText)
        curveUnread && keySize == Curves.P256.bits -> null
        else -> keySize?.let { Curves.forEcKeySize(it) }
    }

    companion object {
        fun of(params: Map<String, ArgValue>, sink: Sink): Context {
            fun text(k: String) = (params[k] as? ArgValue.Const)?.v
            fun int(k: String) = text(k)?.trim()?.toIntOrNull()
            val mgf = when (val v = params["mgfDigest"]) {
                is ArgValue.Const -> Digest.parse(v.v)?.canonical ?: v.v
                null -> null
                else -> Normaliser.RUNTIME
            }
            return Context(
                sink = sink,
                keySize = int("keySize")?.takeIf { it > 0 },
                keySizes = text("keySizes"),
                keySizeSource = text("keySizeSource"),
                curveText = text("curve"),
                curveUnread = params["curve"] is ArgValue.Runtime,
                mode = text("mode"),
                padding = text("padding"),
                digestRuntime = params["digest"] is ArgValue.Runtime,
                mgfDigest = mgf,
                mgf1Default = text("mgf1Default") == "true",
                tagLen = int("tagLen"),
                iterations = int("iterations"),
                functions = text("functions")?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }?.distinct()?.sorted().orEmpty(),
                cipher = text("cipher"),
            )
        }
    }
}

/** Symmetric cipher tokens of the A.14 `base` list, with aliases. */
internal enum class SymCipher(val base: String, val blockBytes: Int, val stream: Boolean = false) {
    AES("AES", 16), AES_WRAP("AES", 16), AES_WRAP_PAD("AES", 16), DES("DES", 8), DESEDE("DESEDE", 8), BLOWFISH("BLOWFISH", 8),
    RC2("RC2", 8), RC4("RC4", 0, stream = true);

    /** `AES_128` (Android name) → 128; otherwise the size from the parameters. */
    fun keySize(token: String, fromParams: Int?): Int? =
        if (this == AES || this == AES_WRAP || this == AES_WRAP_PAD) token.substringAfter("AES_", "").toIntOrNull() ?: fromParams else fromParams

    companion object {
        fun of(token: String): SymCipher? = when (token) {
            "AES", "AES_128", "AES_192", "AES_256" -> AES
            "AESWRAP", "AESWRAP_128", "AESWRAP_192", "AESWRAP_256" -> AES_WRAP
            "AESWRAPPAD" -> AES_WRAP_PAD
            "DES" -> DES
            "DESEDE", "TRIPLEDES", "3DES" -> DESEDE
            "BLOWFISH" -> BLOWFISH
            "RC2" -> RC2
            "RC4", "ARCFOUR" -> RC4
            else -> null
        }
    }
}

/** A JCA mode token: its 1.7 `mode` value, the spelling in a registry name, and whether it is an AEAD mode. */
internal enum class Mode(val cdx: String?, val registryName: String?, val authenticated: Boolean = false) {
    ECB("ecb", "ECB"), CBC("cbc", "CBC"), CTR("ctr", "CTR"), OFB("ofb", "OFB"), GCM("gcm", "GCM", true), CCM("ccm", "CCM", true),
    XTS("other", "XTS"), CTS("other", "CTS"), OCB("other", "OCB", true), SIV("other", "SIV", true), GCM_SIV("other", "GCM-SIV", true),
    CFB1("cfb", "CFB1"), CFB8("cfb", "CFB8"), CFB64("cfb", "CFB64"), CFB128("cfb", "CFB128"),
    NONE(null, null), UNKNOWN("other", null);

    companion object {
        /** `CFB` alone is full-block feedback (CFB128 for AES); `OFBn` is still `ofb`; anything else is `other`. */
        fun of(token: String): Mode = when {
            token == "CFB" || token == "CFB128" -> CFB128
            token == "CFB1" -> CFB1
            token == "CFB8" -> CFB8
            token == "CFB64" -> CFB64
            token.startsWith("OFB") -> OFB
            token == "GCM-SIV" || token == "GCMSIV" -> GCM_SIV
            token == "NONE" -> NONE
            else -> entries.firstOrNull { it.name == token && it != UNKNOWN && it != NONE } ?: UNKNOWN
        }
    }
}
