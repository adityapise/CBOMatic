package dev.cbomatic.api

/**
 * Identity scheme v1 (DESIGN §6.2, Appendix A.2): canonical keys joined with `|` in a fixed order.
 * A missing value is `-`. Fields are trimmed and lower-cased with the root locale, except the case-sensitive ones
 * (pin base64, Keystore alias, raw text of unknown algorithms, `LIBRARY:<name>` owner kind). Inside a field `%` becomes
 * `%25` and `|` becomes `%7C`. Lists are lower-cased, sorted and joined with `,`.
 */
public object IdentityKeys {
    public const val SCHEME: Int = 1
    /** The RSA sizes a generator can get when more than one (`1024,4096`, `1024,unknown`); part of the identity. */
    public const val KEY_SIZES: String = "cbomatic:keySizes"
    private const val MISSING = "-"
    private const val RUNTIME = "runtime"
    private const val PLATFORM_DEFAULT = "platform-default"
    private const val LIBRARY_PREFIX = "LIBRARY:"

    /** `alg|registryName-or-raw|primitive|keySize-or-keySizes-or-paramSet-or-"runtime"|curve|mode|padding|digest`. */
    public fun algorithm(
        registryName: String?,
        raw: String,
        primitive: String,
        keySize: Int?,
        paramSet: String?,
        curve: String?,
        mode: String?,
        padding: String?,
        digest: String?,
        keySizes: String? = null,
    ): String {
        val name = if (registryName != null) field(registryName) else field(raw, caseSensitive = true)
        val size = keySize?.toString() ?: keySizes?.let { field(it) } ?: paramSet?.let { field(it) } ?: RUNTIME
        return join("alg", name, field(primitive), size, field(curve), field(mode), field(padding), field(digest))
    }

    /** `cert|sha256(DER)`. */
    public fun certificate(sha256: String): String = join("cert", field(sha256))

    /** `key|type|sha256(SPKI)`. */
    public fun key(keyType: String, spkiSha256: String?): String = join("key", field(keyType), field(spkiSha256))

    /** High-entropy secret: `secret|alg|length|sha256(bytes)`. */
    public fun secretHighEntropy(algorithm: String, length: Int, sha256: String): String =
        join("secret", field(algorithm), length.toString(), field(sha256))

    /** Low-entropy secret: `secret|alg|length|low-entropy|owner-kind|sinkApi`; never a component ref, never a hash. */
    public fun secretLowEntropy(algorithm: String, length: Int, ownerKind: String, sinkApi: String): String =
        join("secret", field(algorithm), length.toString(), "low-entropy", ownerKindField(ownerKind), field(sinkApi))

    /** `keydef|alias-or-"anon"|<algorithm key fields without the leading "alg">` (owner decision, P02). */
    public fun keyTemplate(alias: String?, algorithmKey: String): String {
        require(algorithmKey.startsWith("alg|")) { "algorithmKey must be an algorithm identity key" }
        return join("keydef", alias?.let { field(it, caseSensitive = true) } ?: "anon", algorithmKey.removePrefix("alg|"))
    }

    /** `pin|sha256-or-sha1|base64hash`, base64 case kept. */
    public fun pin(alg: String, base64: String): String = join("pin", field(alg), field(base64, caseSensitive = true))

    /**
     * `proto|type|stack|sorted(versions)-or-"platform-default"|sorted(cipherSuites)-or-"platform-default"`, and for
     * named TLS groups `|groups=sorted(tlsGroups)`: groups set in code must not describe the default configuration.
     * A comma inside a group name is written `%2C`, so one name is never read as two.
     */
    public fun protocol(type: String, stack: String, versions: List<String>?, cipherSuites: List<String>?, tlsGroups: List<String>? = null): String =
        join("proto", field(type), field(stack), list(versions) ?: PLATFORM_DEFAULT, list(cipherSuites) ?: PLATFORM_DEFAULT) +
            list(tlsGroups, ::escapeGroup)?.let { "|groups=$it" }.orEmpty()

    /**
     * Identity key for typed properties. A key template needs [algorithmKeyForTemplate], the identity key of its
     * algorithm, because [KeyTemplateProps] does not carry the algorithm.
     */
    public fun of(props: CryptoProps, algorithmKeyForTemplate: String? = null): String = when (props) {
        is AlgorithmProps -> algorithm(
            props.registryName, props.raw, props.primitive, props.keySize, props.paramSet,
            props.curve, props.mode, props.padding, props.digest, props.properties[KEY_SIZES],
        )
        is CertificateProps -> certificate(props.sha256)
        is KeyProps -> key(props.keyType, props.spkiSha256)
        is SecretKeyProps -> when (val sha = props.sha256IfHighEntropy) {
            null -> secretLowEntropy(props.algorithm, props.secret.length, props.ownerKind, props.sinkApi)
            else -> secretHighEntropy(props.algorithm, props.secret.length, sha)
        }
        is KeyTemplateProps -> keyTemplate(props.alias, requireNotNull(algorithmKeyForTemplate) { "key template needs its algorithm key" })
        is PinProps -> pin(props.alg, props.base64)
        is ProtocolProps -> protocol(props.type, props.stack, props.versions, props.cipherSuites, props.tlsGroups)
    }

    private fun ownerKindField(ownerKind: String): String =
        if (ownerKind.trim().startsWith(LIBRARY_PREFIX)) field(ownerKind, caseSensitive = true) else field(ownerKind)

    private fun field(value: String?, caseSensitive: Boolean = false): String {
        val t = value?.trim()
        if (t.isNullOrEmpty()) return MISSING
        return escape(if (caseSensitive) t else t.lowercase())
    }

    private fun list(values: List<String>?, escaped: (String) -> String = ::escape): String? =
        values?.map { it.trim().lowercase() }?.filter { it.isNotEmpty() }?.sorted()?.joinToString(",") { escaped(it) }
            ?.ifEmpty { MISSING }

    private fun escape(s: String): String = s.replace("%", "%25").replace("|", "%7C")

    private fun escapeGroup(s: String): String = escape(s).replace(",", "%2C")

    private fun join(vararg fields: String): String = fields.joinToString("|")
}

/** bomRef, slug and component-ref builders (Appendix A.2). */
public object BomRefs {
    private const val SLUG_MAX = 40
    private val nonSlug = Regex("[^a-z0-9]+")

    /** bomRef type prefix per asset type. */
    public fun prefix(type: AssetType): String = when (type) {
        AssetType.ALGORITHM -> "alg"
        AssetType.CERTIFICATE -> "cert"
        AssetType.KEY -> "key"
        AssetType.SECRET_KEY -> "secret"
        AssetType.KEY_TEMPLATE -> "keydef"
        AssetType.PIN -> "pin"
        AssetType.PROTOCOL -> "proto"
    }

    /**
     * Display name lower-cased, every run outside `[a-z0-9]` replaced by `-`, `-` trimmed, cut to 40 characters and
     * trimmed again (owner decision, P02); empty gives [fallback].
     */
    public fun slug(displayName: String, fallback: String): String =
        displayName.lowercase().replace(nonSlug, "-").trim('-').take(SLUG_MAX).trim('-').ifEmpty { fallback }

    /** `<type>:<slug>:<h16>`, where h16 is the first 16 hex of SHA-256(UTF-8(key)). */
    public fun bomRef(type: AssetType, displayName: String, identityKey: String): String {
        val p = prefix(type)
        return "$p:${slug(displayName, p)}:${Hashing.h16(identityKey)}"
    }

    /** Library and other components: `comp:<kind lower>:<slug(name)>:<h16 of "comp|<KIND>|<name>|<version or ->">`. */
    public fun componentRef(kind: ComponentKind, name: String, version: String?): String {
        val k = kind.name.lowercase()
        return "comp:$k:${slug(name, k)}:${Hashing.h16("comp|${kind.name}|$name|${version ?: "-"}")}"
    }

    /** The scanned subject: `subject:<slug(appId or file name)>:<first 16 hex of the file SHA-256>`. */
    public fun subjectRef(appId: String?, fileName: String, fileSha256: String): String =
        "subject:${slug(appId ?: fileName, "subject")}:${fileSha256.lowercase().take(SLUG_MAX_HASH)}"

    /** Per-entry hash child: `file:<slug(path)>:<h16 of the entry path>`. */
    public fun fileRef(entryPath: String): String = "file:${slug(entryPath, "file")}:${Hashing.h16(entryPath)}"

    /**
     * Asserts that no two different identity keys share a bomRef after merging; a collision is internal error
     * `CBM-E000`, exit 3.
     */
    public fun requireUnique(identities: Iterable<Pair<String, String>>) {
        val keysByRef = sortedMapOf<String, MutableSet<String>>()
        for ((key, ref) in identities) keysByRef.getOrPut(ref) { sortedSetOf() }.add(key)
        val clash = keysByRef.entries.firstOrNull { it.value.size > 1 } ?: return
        throw CbomaticInternalException("CBM-E000", "bomRef collision on ${clash.key} (${clash.value.size} identity keys)")
    }

    private const val SLUG_MAX_HASH = 16
}

/** Display names used for bomRef slugs (Appendix A.2 table). */
public object DisplayNames {
    public fun algorithm(registryName: String?, raw: String): String = registryName ?: raw

    /** Subject CN, else apk-signer / apk-upload-signer by role, else cert. */
    public fun certificate(subjectCn: String?, roles: List<CertRole>): String = subjectCn ?: when {
        CertRole.APK_SIGNER in roles -> "apk-signer"
        CertRole.UPLOAD_KEY in roles -> "apk-upload-signer"
        else -> "cert"
    }

    /** `<alg>-<size>-public-key`; without a size `<alg>-public-key`. */
    public fun key(algorithm: String, size: Int?): String = if (size == null) "$algorithm-public-key" else "$algorithm-$size-public-key"

    /** `<alg>-<length*8>-bit-hardcoded-key`. */
    public fun secret(algorithm: String, lengthBytes: Int): String = "$algorithm-${lengthBytes * BITS_PER_BYTE}-bit-hardcoded-key"

    public fun keyTemplate(alias: String?): String = alias ?: "anon"

    public fun pin(alg: String): String = "$alg-pin"

    public fun protocol(stack: String): String = "tls-$stack"

    private const val BITS_PER_BYTE = 8
}
