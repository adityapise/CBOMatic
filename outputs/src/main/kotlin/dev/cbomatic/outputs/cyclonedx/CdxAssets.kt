package dev.cbomatic.outputs.cyclonedx

import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.Asset
import dev.cbomatic.api.CertExtension
import dev.cbomatic.api.CertificateProps
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.EntropyClass
import dev.cbomatic.api.FieldPath
import dev.cbomatic.api.KeyKind
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.KeyTemplateProps
import dev.cbomatic.api.Occurrence
import dev.cbomatic.api.PinProps
import dev.cbomatic.api.ProtocolProps
import dev.cbomatic.api.Provenance
import dev.cbomatic.api.RelationKind
import dev.cbomatic.api.SecretKeyProps
import dev.cbomatic.api.Taxonomy
import dev.cbomatic.api.UnobservableReason
import dev.cbomatic.outputs.cyclonedx.CdxProps.Companion.kebab
import dev.cbomatic.outputs.sanitise.Sanitiser
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * One asset → one `cryptographic-asset` component (A.8 per-type table). Not observable → field omitted and
 * `cbomatic:unobservable:<field>=<reason>` added (§8.2). Every input-derived string goes through [Sanitiser.json].
 */
internal class CdxAssets(private val kindOf: (String) -> ComponentKind) {

    fun component(a: Asset): JsonObject {
        val props = CdxProps()
        a.unobservable.forEach { (f, r) -> props.unobservable(f.p, r) }
        val crypto = when (val p = a.props) {
            is AlgorithmProps -> algorithm(p, props)
            is CertificateProps -> certificate(a, p, props)
            is KeyProps -> key(a, p, props)
            is SecretKeyProps -> secret(a, p, props)
            is KeyTemplateProps -> template(a, p, props)
            is PinProps -> pin(a, p, props)
            is ProtocolProps -> protocol(a, p, props)
        }
        val evidence = evidence(a, props)
        common(a, props)
        return buildJsonObject {
            put("type", CRYPTOGRAPHIC_ASSET)
            put("bom-ref", a.bomRef)
            put("name", s(a.name))
            put("cryptoProperties", crypto)
            evidence?.let { put("evidence", it) }
            put("properties", props.json())
        }
    }

    // ---- per asset type -----------------------------------------------------------------------------------------

    private fun algorithm(p: AlgorithmProps, props: CdxProps): JsonObject {
        p.properties.forEach { (k, v) -> if (k.startsWith(CdxProps.PREFIX)) props.raw(k, s(v)) }
        val body = buildJsonObject {
            put("primitive", enumOr(p.primitive, CdxEnums.PRIMITIVES, UNKNOWN, "primitive", props))
            p.family?.let { if (it in CdxEnums.FAMILIES) put("algorithmFamily", it) else props.dcIfAbsent("algorithmFamily", s(it)) }
            val paramSet = p.paramSet ?: p.keySize?.toString()
            if (paramSet != null) put("parameterSetIdentifier", s(paramSet)) else if (sizeExpected(p)) props.unobservable(PARAM_SET, UnobservableReason.RUNTIME_VALUE)
            p.curve?.let { if (it in CdxEnums.CURVES) put("ellipticCurve", it) else props.dcIfAbsent("ellipticCurve", s(it)) }
            val mode = p.mode
            if (mode != null) put("mode", enumOr(mode, CdxEnums.MODES, OTHER, "mode", props)) else if (modeExpected(p)) props.unobservable(MODE, UnobservableReason.RUNTIME_VALUE)
            p.padding?.let { put("padding", enumOr(it, CdxEnums.PADDINGS, OTHER, "padding", props)) }
            val known = p.functions.filter { it in CdxEnums.FUNCTIONS }
            val unknown = p.functions.filter { it !in CdxEnums.FUNCTIONS }
            if (unknown.isNotEmpty()) props.dc("cryptoFunctions", unknown.joinToString(",") { s(it) })
            val functions = (known + if (unknown.isEmpty()) emptyList() else listOf(OTHER)).distinct().sorted()
            if (functions.isEmpty()) props.unobservable(FUNCTIONS, UnobservableReason.RUNTIME_VALUE) else put("cryptoFunctions", strings(functions))
            val classical = p.classicalLevel
            if (classical != null) put("classicalSecurityLevel", classical) else props.unobservable(CLASSICAL, UnobservableReason.RUNTIME_VALUE)
            p.nistQLevel?.let { put("nistQuantumSecurityLevel", it) }
        }
        props.dc("hndlExposure", kebab(p.hndl))
        if (p.registryName == null) props.dc("raw", s(p.raw))
        return buildJsonObject {
            put("assetType", "algorithm")
            put("algorithmProperties", body)
            p.oid?.let { put("oid", s(it)) }
        }
    }

    private fun certificate(a: Asset, p: CertificateProps, props: CdxProps): JsonObject {
        val body = buildJsonObject {
            optional("serialNumber", p.serialHex?.let { s(it) }, props)
            optional("subjectName", p.subject?.let { s(it) }, props)
            optional("issuerName", p.issuer?.let { s(it) }, props)
            optional("notValidBefore", p.notBefore?.let { date(it) }, props)
            optional("notValidAfter", p.notAfter?.let { date(it) }, props)
            put("certificateFormat", X509)
            optional("certificateFileExtension", p.fileExtension?.let { s(it) }, props)
            hash(p.sha256)?.let { put("fingerprint", it) }
            if (p.extensions.isNotEmpty()) put("certificateExtensions", JsonArray(p.extensions.map { extension(it) }))
            related(a)?.let { put("relatedCryptographicAssets", it) }
        }
        if (p.roles.isNotEmpty()) props.dc("role", p.roles.joinToString(",") { kebab(it) })
        return buildJsonObject {
            put("assetType", "certificate")
            put("certificateProperties", body)
        }
    }

    private fun key(a: Asset, p: KeyProps, props: CdxProps): JsonObject {
        props.dc(KEY_KIND, kebab(p.keyKind))
        return material(a, props, Material(type = p.keyType, size = p.size, sizeReason = UnobservableReason.RUNTIME_VALUE, fingerprint = p.spkiSha256, securedBy = p.securedBy))
    }

    private fun secret(a: Asset, p: SecretKeyProps, props: CdxProps): JsonObject {
        props.dc(KEY_KIND, kebab(KeyKind.HARDCODED_SECRET))
        // A.15: a low-entropy secret gets no hash at all; the model guarantees sha256IfHighEntropy is null then.
        val fp = p.sha256IfHighEntropy?.takeIf { p.secret.entropy == EntropyClass.HIGH }
        return material(a, props, Material(type = SECRET_KEY, size = p.secret.length * BITS_PER_BYTE, fingerprint = fp))
    }

    private fun template(a: Asset, p: KeyTemplateProps, props: CdxProps): JsonObject {
        props.dc(KEY_KIND, kebab(KeyKind.DEVICE_GENERATED_TEMPLATE))
        return material(
            a, props,
            Material(
                type = KEY, id = p.alias, idReason = UnobservableReason.RUNTIME_VALUE, lifecycleReason = UnobservableReason.DEVICE_GENERATED,
                size = p.size, sizeReason = UnobservableReason.RUNTIME_VALUE, securedBy = STRONGBOX.takeIf { p.strongBox == true },
            ),
        )
    }

    private fun pin(a: Asset, p: PinProps, props: CdxProps): JsonObject {
        props.dc(KEY_KIND, kebab(KeyKind.PINNED_KEY_HASH))
        if (p.hosts.isNotEmpty()) props.dc("hosts", p.hosts.joinToString(",") { s(it) })
        return material(
            a, props,
            Material(
                type = DIGEST, idReason = null, value = s("${p.alg}/${p.base64}"), sizeReason = UnobservableReason.NOT_IN_ARTEFACT,
                expiration = p.expiration, extraRelated = p.matchedCertRef?.let { listOf(CERTIFICATE to it) }.orEmpty(),
            ),
        )
    }

    private fun protocol(a: Asset, p: ProtocolProps, props: CdxProps): JsonObject {
        val versions = p.versions?.filter { it.isNotBlank() }?.distinct()?.sorted()?.takeIf { it.isNotEmpty() }
        val suites = p.cipherSuites?.filter { it.isNotBlank() }?.distinct()?.sorted()?.takeIf { it.isNotEmpty() }
        val groups = p.tlsGroups?.filter { it.isNotBlank() }?.distinct()?.sorted()?.takeIf { it.isNotEmpty() }
        val body = buildJsonObject {
            put("type", enumOr(p.type, CdxEnums.PROTOCOL_TYPES, OTHER, "protocolType", props))
            when {
                versions == null -> props.unobservable(VERSION, UnobservableReason.PLATFORM_DEFAULT)
                versions.size == 1 -> put("version", s(versions.single()))
                else -> props.dc("versions", versions.joinToString(",") { s(it) })
            }
            if (suites == null) {
                props.unobservable(CIPHER_SUITES, UnobservableReason.PLATFORM_DEFAULT)
            } else {
                put(
                    "cipherSuites",
                    JsonArray(
                        suites.map { name ->
                            buildJsonObject {
                                put("name", s(name))
                                groups?.let { put("tlsGroups", strings(it.map { g -> s(g) })) }
                            }
                        },
                    ),
                )
            }
            related(a)?.let { put("relatedCryptographicAssets", it) }
        }
        props.dc("stack", s(p.stack))
        if (p.appliesToStack != p.stack) props.dc("appliesToStack", s(p.appliesToStack))
        if (versions == null) p.platformRange?.let { props.dc("platformRange", s(it)) }
        if (suites == null && groups != null) props.dc("tlsGroups", groups.joinToString(",") { s(it) })
        return buildJsonObject {
            put("assetType", "protocol")
            put("protocolProperties", body)
        }
    }

    // ---- related-crypto-material ------------------------------------------------------------------------------

    /** Fields of a `relatedCryptoMaterialProperties` body and the reasons used when a field is not observable. */
    private class Material(
        val type: String,
        val id: String? = null,
        /** Reason when no id is observed or declared; null = no id field for this type (pins). */
        val idReason: UnobservableReason? = UnobservableReason.NOT_IN_ARTEFACT,
        /** Reason for state, creationDate and activationDate when not declared. */
        val lifecycleReason: UnobservableReason = UnobservableReason.NOT_IN_ARTEFACT,
        val value: String? = null,
        val size: Int? = null,
        val sizeReason: UnobservableReason? = null,
        val fingerprint: String? = null,
        val securedBy: String? = null,
        val expiration: LocalDate? = null,
        val extraRelated: List<Pair<String, String>> = emptyList(),
    )

    private fun material(a: Asset, props: CdxProps, m: Material): JsonObject {
        val body = buildJsonObject {
            put("type", m.type)
            val id = m.id?.let { s(it) } ?: declared(a, ID)
            if (id != null) put("id", id) else m.idReason?.let { props.unobservable(ID.p, it) }
            val state = declared(a, STATE)?.takeIf { it in CdxEnums.KEY_STATES }
            if (state != null) put("state", state) else props.unobservable(STATE.p, m.lifecycleReason)
            dateField(a, CREATION, "creationDate", m.lifecycleReason, props)
            dateField(a, ACTIVATION, "activationDate", m.lifecycleReason, props)
            m.expiration?.let { put("expirationDate", "${it}$MIDNIGHT") }
            m.value?.let { put("value", it) }
            if (m.size != null) put("size", m.size) else m.sizeReason?.let { props.unobservable(SIZE, it) }
            m.fingerprint?.let { f -> hash(f)?.let { put("fingerprint", it) } }
            m.securedBy?.let { put("securedBy", buildJsonObject { put("mechanism", s(it)) }) }
            related(a, m.extraRelated)?.let { put("relatedCryptographicAssets", it) }
        }
        return buildJsonObject {
            put("assetType", RELATED_CRYPTO_MATERIAL)
            put("relatedCryptoMaterialProperties", body)
        }
    }

    /** Puts [key] = [value] (a certificate field), or marks the field `not-in-artefact` when [value] is null. */
    private fun JsonObjectBuilder.optional(key: String, value: String?, props: CdxProps) {
        if (value != null) put(key, value) else props.unobservable(key, UnobservableReason.NOT_IN_ARTEFACT)
    }

    private fun JsonObjectBuilder.dateField(a: Asset, field: FieldPath, key: String, reason: UnobservableReason, props: CdxProps) {
        val v = declared(a, field)
        if (v != null) put(key, v) else props.unobservable(field.p, reason)
    }

    /** A declared supplement value that is shown (DECLARED or OBSERVED_AND_DECLARED); CONFLICT keeps the observed one. */
    private fun declared(a: Asset, field: FieldPath): String? {
        val prov = a.provenance[field] ?: return null
        if (prov != Provenance.DECLARED && prov != Provenance.OBSERVED_AND_DECLARED) return null
        return a.declared[field]?.let { s(it) }
    }

    // ---- shared -----------------------------------------------------------------------------------------------

    /** `relatedCryptographicAssets` from the asset's relations (+ [extra]); null when there is none. */
    private fun related(a: Asset, extra: List<Pair<String, String>> = emptyList()): JsonArray? {
        val refs = a.relations.flatMap { (kind, refs) -> refs.map { relationType(kind) to it } } + extra
        if (refs.isEmpty()) return null
        return JsonArray(
            refs.distinct().map { (type, ref) ->
                buildJsonObject {
                    put("type", type)
                    put("ref", ref)
                }
            },
        )
    }

    private fun relationType(k: RelationKind): String = when (k) {
        RelationKind.SIGNATURE_ALG -> "signatureAlgorithm"
        RelationKind.PUBLIC_KEY -> "publicKey"
        RelationKind.ALGORITHM -> "algorithm"
    }

    private fun extension(e: CertExtension): JsonObject = buildJsonObject {
        val name = e.name
        if (name != null && name in CdxEnums.COMMON_EXTENSIONS) {
            put("commonExtensionName", name)
            put("commonExtensionValue", s(e.value))
        } else {
            put("customExtensionName", s(name ?: e.oid))
            put("customExtensionValue", s(e.value))
        }
    }

    /**
     * `evidence`: one `identity` entry for the name with one method per distinct (technique, sinkApi or analyzer),
     * plus an `attestation` method when supplement values were applied; up to [MAX_OCCURRENCES] occurrences.
     */
    private fun evidence(a: Asset, props: CdxProps): JsonObject? {
        val methods = sortedMapOf<Pair<String, String>, Confidence>(compareBy({ it.first }, { it.second }))
        for (o in a.occurrences) {
            val key = technique(a, o) to s(o.sinkApi ?: o.analyzer)
            val prev = methods[key]
            if (prev == null || o.confidence.ordinal < prev.ordinal) methods[key] = o.confidence
        }
        if (a.provenance.values.any { it != Provenance.OBSERVED }) methods[ATTESTATION to SUPPLEMENT] = Confidence.MEDIUM
        val shown = a.occurrences.take(MAX_OCCURRENCES)
        val omitted = a.occurrencesOmitted + (a.occurrences.size - shown.size)
        if (omitted > 0) props.dc("occurrencesOmitted", omitted.toString())
        if (methods.isEmpty() && shown.isEmpty()) return null
        return buildJsonObject {
            if (methods.isNotEmpty()) {
                val best = methods.values.minBy { it.ordinal }
                put(
                    "identity",
                    buildJsonArray {
                        add(
                            buildJsonObject {
                                put("field", "name")
                                put("confidence", score(best))
                                put("concludedValue", s(a.name))
                                put(
                                    "methods",
                                    JsonArray(
                                        methods.map { (k, c) ->
                                            buildJsonObject {
                                                put("technique", k.first)
                                                put("confidence", score(c))
                                                put("value", k.second)
                                            }
                                        },
                                    ),
                                )
                            },
                        )
                    },
                )
            }
            if (shown.isNotEmpty()) {
                put(
                    "occurrences",
                    JsonArray(
                        shown.map { o ->
                            buildJsonObject {
                                put("location", s(o.loc.file))
                                o.loc.symbol?.let { put("symbol", s(it)) }
                                o.loc.offset?.let { put("offset", it) }
                            }
                        },
                    ),
                )
            }
        }
    }

    /** §8.2 techniques: manifest/NSC → manifest-analysis; certificate known only from the pin-db → hash-comparison; else binary-analysis. */
    private fun technique(a: Asset, o: Occurrence): String = when {
        (a.props as? CertificateProps)?.fromPinDbOnly == true -> "hash-comparison"
        o.analyzer == MANIFEST_ANALYZER -> "manifest-analysis"
        else -> "binary-analysis"
    }

    /** A.8 per-asset properties, always present and when they apply. */
    private fun common(a: Asset, props: CdxProps) {
        val worst = a.ruleHits.minWithOrNull(compareBy({ it.severity.ordinal }, { it.actionOwner.ordinal }, { it.ruleId }))
        props.dc("status", a.status.name)
        props.dc("quantumStatus", a.quantumStatus.name)
        a.rsaToday?.let { props.dc("rsaToday", it.text) }
        props.dc("severity", worst?.severity?.name ?: NONE)
        props.dc("actionOwner", worst?.let { kebab(it.actionOwner) } ?: NONE)
        props.dc("ruleIds", a.ruleHits.map { it.ruleId }.distinct().sorted().joinToString(",") { s(it) }.ifEmpty { NONE })
        props.dc("usage", a.occurrences.map { it.usage.name }.distinct().sorted().joinToString(",").ifEmpty { NONE })
        props.dc("owner", a.occurrences.map { kindOf(it.componentRef).name }.distinct().sorted().joinToString(",").ifEmpty { NONE })
        props.dc("confidence", a.occurrences.minByOrNull { it.confidence.ordinal }?.confidence?.name ?: NONE)
        a.statusInheritedFrom?.let { props.dc("statusInheritedFrom", it) }
        if (a.storedOnlyInLibraryOrNativeFiles) props.dc("storedOnlyInLibraryOrNativeFiles", "true")
        a.ruleHits.filter { it.ruleId.startsWith(FINDING_PREFIX) }.forEach { h -> props.dc("finding:${s(h.ruleId)}", "${h.severity.name}: ${s(h.message)}") }
        a.provenance.forEach { (f, p) -> props.dc("provenance:${s(f.p)}", provenanceText(p)) }
    }

    /** A block cipher that encrypts or decrypts always has a mode: one that is missing was not read. */
    private fun modeExpected(p: AlgorithmProps): Boolean = p.primitive == "block-cipher" && p.functions.any { it == "encrypt" || it == "decrypt" }

    private fun sizeExpected(p: AlgorithmProps): Boolean = when (p.taxonomy) {
        Taxonomy.RSA, Taxonomy.DSA, Taxonomy.FFDH -> true
        Taxonomy.ECC -> p.curve == null
        Taxonomy.SYM -> p.base.uppercase(Locale.ROOT) == AES
        else -> false
    }

    private fun enumOr(value: String, allowed: Set<String>, fallback: String, property: String, props: CdxProps): String {
        if (value in allowed) return value
        props.dcIfAbsent(property, s(value))
        return fallback
    }

    private fun CdxProps.dcIfAbsent(name: String, value: String) {
        if (!has(CdxProps.PREFIX + name)) dc(name, value)
    }

    companion object {
        /** §8.2: at most this many `evidence.occurrences` per asset (fixed by the design, not a tunable budget). */
        const val MAX_OCCURRENCES: Int = 1000

        private const val CRYPTOGRAPHIC_ASSET = "cryptographic-asset"
        private const val RELATED_CRYPTO_MATERIAL = "related-crypto-material"
        private const val X509 = "X.509"
        private const val UNKNOWN = "unknown"
        private const val OTHER = "other"
        private const val NONE = "none"
        private const val KEY = "key"
        private const val SECRET_KEY = "secret-key"
        private const val DIGEST = "digest"
        private const val CERTIFICATE = "certificate"
        private const val STRONGBOX = "StrongBox"
        private const val KEY_KIND = "keyKind"
        private const val AES = "AES"
        private const val FINDING_PREFIX = "FIND-"
        private const val MANIFEST_ANALYZER = "manifest"
        private const val ATTESTATION = "attestation"
        private const val SUPPLEMENT = "supplement"
        private const val BITS_PER_BYTE = 8
        private const val MIDNIGHT = "T00:00:00Z"
        private const val PARAM_SET = "algorithmProperties.parameterSetIdentifier"
        private const val FUNCTIONS = "algorithmProperties.cryptoFunctions"
        private const val MODE = "algorithmProperties.mode"
        private const val CLASSICAL = "algorithmProperties.classicalSecurityLevel"
        private const val VERSION = "protocolProperties.version"
        private const val CIPHER_SUITES = "protocolProperties.cipherSuites"
        private const val SIZE = "relatedCryptoMaterialProperties.size"
        private const val CONFIDENCE_HIGH = 0.9
        private const val CONFIDENCE_MEDIUM = 0.6
        private const val CONFIDENCE_LOW = 0.3

        val ID = FieldPath("relatedCryptoMaterialProperties.id")
        val STATE = FieldPath("relatedCryptoMaterialProperties.state")
        val CREATION = FieldPath("relatedCryptoMaterialProperties.creationDate")
        val ACTIVATION = FieldPath("relatedCryptoMaterialProperties.activationDate")

        private val DATE: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.ROOT).withZone(ZoneOffset.UTC)
        private val SHA256_HEX = Regex("^[0-9a-fA-F]{64}$")

        /** Input-derived text for JSON (§11.2). */
        fun s(v: String): String = Sanitiser.json(v)

        /** UTC `date-time` with `Z`, whole seconds. */
        fun date(i: Instant): String = DATE.format(i)

        /** CycloneDX evidence confidence 0.9 / 0.6 / 0.3 (Appendix C). */
        fun score(c: Confidence): Double = when (c) {
            Confidence.HIGH -> CONFIDENCE_HIGH
            Confidence.MEDIUM -> CONFIDENCE_MEDIUM
            Confidence.LOW -> CONFIDENCE_LOW
        }

        /** `{alg: SHA-256, content}` for a 64-hex digest; null for anything else (never invalid output). */
        fun hash(sha256: String): JsonObject? = if (!SHA256_HEX.matches(sha256)) null else buildJsonObject {
            put("alg", "SHA-256")
            put("content", sha256.lowercase(Locale.ROOT))
        }

        fun strings(values: List<String>): JsonArray = JsonArray(values.map { JsonPrimitive(it) })

        /** A.7 `[CBOMatic] Source` spelling for field provenance. */
        fun provenanceText(p: Provenance): String = when (p) {
            Provenance.OBSERVED -> "observed"
            Provenance.DECLARED -> "declared"
            Provenance.OBSERVED_AND_DECLARED -> "observed+declared"
            Provenance.CONFLICT -> "conflict"
        }
    }
}
