package dev.cbomatic.engine.merge

import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.AssetNames
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.BomRefs
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.CertificateProps
import dev.cbomatic.api.CodeFinding
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.CryptoProps
import dev.cbomatic.api.DisplayNames
import dev.cbomatic.api.FieldPath
import dev.cbomatic.api.Provenance
import dev.cbomatic.api.IdentityKeys
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.KeyKind
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.KeyTemplateFound
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.CaRole
import dev.cbomatic.api.Hashing
import dev.cbomatic.api.ModelOrder
import dev.cbomatic.api.ModelOrder.sortedDistinct
import dev.cbomatic.api.Occurrence
import dev.cbomatic.api.PathGlob
import dev.cbomatic.api.PinFound
import dev.cbomatic.api.PinProps
import dev.cbomatic.api.PrivateKeyFound
import dev.cbomatic.api.ProductFacts
import dev.cbomatic.api.ProtocolConfigFound
import dev.cbomatic.api.ProtocolProps
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.api.Purpose
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.RelationKind
import dev.cbomatic.api.SecretKeyFound
import dev.cbomatic.api.SecretKeyProps
import dev.cbomatic.api.SigningNotes
import dev.cbomatic.api.Taxonomy
import dev.cbomatic.api.UnknownSigningBlock
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.attribute.AttributedFinding
import dev.cbomatic.engine.attribute.AttributionResult
import dev.cbomatic.engine.attribute.DetectedLibrary
import dev.cbomatic.engine.attribute.Owner
import dev.cbomatic.engine.normalise.Curves
import dev.cbomatic.engine.normalise.Normaliser
import dev.cbomatic.engine.normalise.Primitive
import java.util.Base64
import java.util.SortedMap

/** Merger settings: `--include-capabilities`, `--subject-only`, the occurrence cap (A.5) and the Cronet note (A.16). */
public data class MergeOptions(
    val maxOccurrencesPerAsset: Int,
    val cronetPqDefaultFromMajor: Int,
    val includeCapabilities: Boolean = false,
    /** `--subject-only` (§5.8): only effective together with `--subject-packages`. */
    val subjectOnly: Boolean = false,
    /** Entries that hold the app's own compiled code (`frameworks.yaml`): material in them is never "bundled" (C12). */
    val compiledAppCode: List<PathGlob>,
    /** False when findings can be missing (partial scan, findings cap): the app's own place can be one, so no mark (C12). */
    val allPlacesSeen: Boolean,
)

/** The app as a component: name (app id, else the file name) and version name. */
public data class MergeSubject(val appId: String?, val versionName: String?, val fileName: String, val scannedLibrary: Boolean = false)

/** An asset after merging, before policy: identity, bomRef, merged properties, relations (bomRefs) and occurrences. */
public data class MergedAsset(
    val bomRef: String,
    val identityKey: String,
    val type: AssetType,
    val props: CryptoProps,
    val relations: SortedMap<RelationKind, List<String>>,
    /** Sorted by [ModelOrder.occurrence], at most `occurrences-per-asset`. */
    val occurrences: List<Occurrence>,
    val occurrencesOmitted: Int,
    /** Slug part of the bomRef: the A.2 display name, used for top-action ordering. */
    val name: String,
    /** Field provenance after the supplement step (§6.1, §8.9). */
    val provenance: SortedMap<FieldPath, Provenance> = sortedMapOf(),
    /** Declared supplement values per field (kept next to an observed value on CONFLICT). */
    val declared: SortedMap<FieldPath, String> = sortedMapOf(),
    /** Display name for every output ([AssetNames]); becomes [dev.cbomatic.api.Asset.name]. */
    val displayName: String = name,
    /** [RsaProof] name → the places that have it; taken from all occurrences, before the cap. */
    val proofs: Map<String, ProofPlaces> = emptyMap(),
    /** See [dev.cbomatic.api.Asset.storedOnlyInLibraryOrNativeFiles]; decided from all occurrences, before the cap. */
    val storedOnlyInLibraryOrNativeFiles: Boolean = false,
    /** F02b: the same question for an RSA algorithm asset, which the C12 mark does not cover. */
    val rsaOnlyStored: Boolean = false,
)

/** The places of one proof, at most `occurrences-per-asset` of them, and how many more there are. */
public data class ProofPlaces(val places: List<Occurrence>, val omitted: Int)

/** Facts about the input that rules match with the `input.` and `signing.` keys (A.4), from [InputFact]s and the manifest. */
public data class InputFacts(
    val janus: Boolean = false,
    val debuggable: Boolean? = null,
    val minSdk: Int? = null,
    val v1Only: Boolean = false,
    val v1Sha1Only: Boolean = false,
    val v32HybridPair: Boolean = false,
    val v32Stripped: Boolean = false,
    /** Not matched by rules; the report and `findings.csv` list them. Sorted by location, then detail. */
    val unknownSigningBlocks: List<UnknownSigningBlock> = emptyList(),
)

/** Merger output: components (by ref), assets (by bomRef) and input facts. */
public data class MergeResult(
    val components: List<ComponentFacts>,
    val assets: List<MergedAsset>,
    val input: InputFacts,
)

/**
 * The merger (DESIGN §4 diagram, §6.2, A.2; P16a): normalised and attributed findings → assets with identity v1 and
 * bomRefs, one asset per identity key with all its occurrences (owners kept per occurrence), relations
 * (`SIGNATURE_ALG`, `PUBLIC_KEY`, `ALGORITHM`) and components. Every certificate gets its signature-algorithm and
 * public-key assets. Pins are built from [PinAssets] drafts. Code findings attach to the protocol asset of their stack
 * (created if absent, §7.1). Capability-only assets become component capabilities unless `--include-capabilities`
 * (§5.1.3); with it, the `provides` names of detected libraries become assets too (A.8). With `--subject-only`, assets
 * with no `SDK_UNDER_ANALYSIS` occurrence are dropped (§5.8). The bomRef uniqueness check after merging throws
 * `CBM-E000` (exit 3).
 */
public class Merger(private val normaliser: Normaliser, private val options: MergeOptions) {

    /** Findings that are sorted into assets; [finish] builds the result and no longer needs the findings. */
    public interface Collected {
        public fun finish(): MergeResult
    }

    public fun merge(attribution: AttributionResult, product: ProductFacts?, subject: MergeSubject): MergeResult = collect(attribution, product, subject).finish()

    /**
     * The first half of [merge]. The result does not refer to [attribution], so the caller can free the findings before
     * [Collected.finish]: at the findings cap both together are too much for the parent's heap (§4.4).
     */
    public fun collect(attribution: AttributionResult, product: ProductFacts?, subject: MergeSubject): Collected =
        Run(attribution.libraries, product, subject).apply { collect(attribution.findings) }

    private inner class Run(libraries: List<DetectedLibrary>, private val product: ProductFacts?, subject: MergeSubject) : Collected {
        private val scannedLibrary = subject.scannedLibrary
        private val components = ComponentTable(subject.appId ?: subject.fileName, subject.versionName, libraries, CronetNote(options.cronetPqDefaultFromMajor))
        private val builders = sortedMapOf<String, Builder>()
        private val facts = mutableSetOf<String>()
        private val unknownBlocks = mutableSetOf<UnknownSigningBlock>()

        /** One instance per distinct argument list: most occurrences of an algorithm have the same one. */
        private val argLists = HashMap<List<ArgValue>, List<ArgValue>>()

        /** [Owner.certain] of the finding being added. */
        private var certain = false

        fun collect(findings: List<AttributedFinding>) {
            val sigUse = signatureUses(findings)
            val codes = mutableListOf<AttributedFinding>()
            findings.forEachIndexed { i, a ->
                val ref = components.ref(a.owner)
                certain = a.owner.certain
                when (val f = a.finding) {
                    is AlgorithmUse -> {
                        algorithms(f, ref)
                        keyStorePassword(f, ref)
                    }
                    is CertificateFound -> certificate(f, ref, sigUse[i]?.let { findings[it].finding as AlgorithmUse })
                    is PublicKeyFound -> publicKey(f, ref, Base64.getDecoder().decode(f.spkiBase64), f.keyKind)
                    is PrivateKeyFound -> privateKey(f, ref)
                    is SecretKeyFound -> secret(f, ref, a.owner)
                    is KeyTemplateFound -> template(f, ref)
                    is PinFound -> pin(f, ref)
                    is ProtocolConfigFound -> protocol(f, ref)
                    is CodeFinding -> codes += a
                    is InputFact -> {
                        facts += f.code
                        if (f.code == SigningNotes.UNKNOWN_BLOCK) unknownBlocks += UnknownSigningBlock(f.loc.file, f.detail)
                    }
                    is LibraryFound -> Unit
                }
            }
            codes.forEach { code(it.finding as CodeFinding, components.ref(it.owner)) }
            if (options.includeCapabilities) {
                findings.forEach { a -> (a.finding as? LibraryFound)?.let { provided(it, components.ref(a.owner)) } }
            }
        }

        override fun finish(): MergeResult {
            var kept = builders.values.toList()
            if (!options.includeCapabilities) {
                val (capOnly, used) = kept.partition { b -> b.occurrences.all { it.usage == Usage.CAPABILITY } }
                capOnly.forEach { b -> b.occurrences.map { it.componentRef }.distinct().forEach { components.addCapability(it, b.capabilityLabel()) } }
                kept = used
            }
            if (options.subjectOnly) {
                kept = kept.filter { b -> b.occurrences.any { components.kind(it.componentRef) == ComponentKind.SDK_UNDER_ANALYSIS } }
            }
            val assets = assets(kept)
            return MergeResult(components.facts(), assets, inputFacts())
        }

        // ---- findings ------------------------------------------------------------------------------------------

        /** Normalised algorithm assets of [use]; returns their identity keys. */
        private fun algorithms(use: AlgorithmUse, ref: String): List<String> = normaliser.normalise(use).map { p ->
            val o = occurrence(use, ref, use.sinkApi, listOfNotNull(use.rawAlgorithm, use.provider))
            val b = builder(IdentityKeys.of(p), AssetType.ALGORITHM).add(p, o)
            if (p.taxonomy == Taxonomy.RSA && p.primitive == Primitive.PKE && use.usage != Usage.CAPABILITY) {
                fun told(param: String) = (use.params[param] as? ArgValue.Const)?.v == "true"
                // A bare "RSA" from a provider that cannot be read may be Android's raw default: to check, never weak.
                val unread = p.padding == null && AlgFlag.PROVIDER_DEFAULT_PADDING in p.flags && use.provider != null && use.provider !is ArgValue.Const
                RsaProof.of(if (unread) "raw" else p.padding, p.functions, told("textInput"), told("privateKey"), told("modeUnknown"))
                    .forEach { b.prove(if (unread) RsaProof.RAW_OPEN else it, o) }
            }
            // An Ed25519 or ML-DSA key has the identity of its signatures, but a key alone signs nothing.
            if (p.primitive == Primitive.SIGNATURE && use.usage != Usage.CAPABILITY && use.sinkApi != SINK_KEY) {
                if (AlgFlag.SELF_SIGNATURE in use.flags) b.selfSigned = true else b.prove(RsaProof.SIGNATURE_USED, o)
            }
            b.key
        }

        /**
         * `KeyStore.load(stream, password)` with a constant password (the DEX analyzer keeps only the secret's shape,
         * §5.5) marks the calling component `KEYSTORE_CONST_PW`, so `FIND-KEYSTORE-CONST-PW` fires (P16b open point,
         * owner 20 Dec 2026). A run-time password or a capability-only use never marks.
         */
        private fun keyStorePassword(use: AlgorithmUse, ref: String) {
            if (use.usage == Usage.CAPABILITY || !use.sinkApi.startsWith(KEYSTORE_PREFIX)) return
            if (use.params[PASSWORD] is ArgValue.Secret) components.addMarker(ref, KEYSTORE_CONST_PW)
        }

        private fun certificate(f: CertificateFound, ref: String, paired: AlgorithmUse?) {
            val der = Base64.getDecoder().decode(f.derBase64)
            val c = CertReader.certificate(der, f.details)
            val d = c?.details
            val props = CertificateProps(
                sha256 = d?.sha256 ?: Hashing.sha256Hex(der), serialHex = d?.serialHex, subject = d?.subject, issuer = d?.issuer,
                notBefore = d?.notBefore, notAfter = d?.notAfter, roles = listOf(f.role), caRole = d?.caRole ?: CaRole.UNKNOWN,
                fileExtension = f.fileExtension, extensions = d?.extensions.orEmpty(), inPublicRootStore = null, pinDbLabel = null,
                debugSigner = c?.debugSigner ?: false, fromPinDbOnly = false,
            )
            val key = IdentityKeys.of(props)
            val b = builder(key, AssetType.CERTIFICATE)
            b.add(props, occurrence(f, ref, null, emptyList()))
            b.display(c?.subjectCn)
            if (c == null) return
            // Public key (PUBLIC_KEY) and signature algorithm (SIGNATURE_ALG): always created for a certificate.
            c.key?.let { k -> b.relate(RelationKind.PUBLIC_KEY, keyAsset(f, ref, k, PUBLIC, keyKind(f.role), shipped = false, size = keySize(k))) }
            val sig = paired ?: signatureUse(f, c)
            algorithms(sig, ref).forEach { b.relate(RelationKind.SIGNATURE_ALG, it) }
        }

        /** The certificate's own signature algorithm, as the material analyzer emits it (P14a). */
        private fun signatureUse(f: CertificateFound, c: CertFacts): AlgorithmUse {
            val params = sortedMapOf<String, ArgValue>()
            val k = c.key
            if (c.details.selfIssued && k != null) {
                if (k.curve == null) k.size?.let { params[KEY_SIZE] = ArgValue.Const(it.toString()) } else params[CURVE] = ArgValue.Const(k.curve)
            }
            val flags = listOfNotNull(AlgFlag.SIGNATURE_CONTEXT, AlgFlag.SELF_SIGNATURE.takeIf { c.details.selfIssued }).sorted()
            return AlgorithmUse(f.loc, f.componentHint, f.usage, f.confidence, f.analyzer, SINK_CERT, ArgValue.Const(c.details.signatureAlgorithm), null, params, flags, Purpose.SIGNATURE)
        }

        private fun publicKey(f: RawFinding, ref: String, spki: ByteArray, kind: KeyKind) {
            val k = CertReader.publicKey(spki) ?: return
            keyAsset(f, ref, k, PUBLIC, kind, shipped = false, size = keySize(k))
        }

        private fun privateKey(f: PrivateKeyFound, ref: String) {
            val k = KeyFacts(f.keyType, f.size, f.curve, f.derivedSpkiSha256 ?: "")
            keyAsset(f, ref, k, PRIVATE, KeyKind.EMBEDDED, shipped = true, size = f.size, spki = f.derivedSpkiSha256)
        }

        /** A key asset with its `ALGORITHM` relation; returns its identity key. */
        private fun keyAsset(f: RawFinding, ref: String, k: KeyFacts, type: String, kind: KeyKind, shipped: Boolean, size: Int?, spki: String? = k.spkiSha256): String {
            val curve = k.curve?.let { Curves.of(it)?.short ?: it }
            val props = KeyProps(type, size, curve, spki, kind, null, shipped)
            val b = builder(IdentityKeys.of(props), AssetType.KEY)
            b.add(props, occurrence(f, ref, null, emptyList()))
            b.display(DisplayNames.key(k.algorithm, size))
            keyAlgorithm(f, ref, k.algorithm, k.size, k.curve).forEach { b.relate(RelationKind.ALGORITHM, it) }
            return b.key
        }

        /** The algorithm asset of a key: `RSA-2048`, `EC-P-256`, `Ed25519`, `ML-DSA-65` (§5.2 key-generation naming). */
        private fun keyAlgorithm(f: RawFinding, ref: String, algorithm: String, size: Int?, curve: String?): List<String> {
            val params = sortedMapOf<String, ArgValue>()
            size?.let { params[KEY_SIZE] = ArgValue.Const(it.toString()) }
            curve?.let { params[CURVE] = ArgValue.Const(it) }
            val use = AlgorithmUse(f.loc, f.componentHint, f.usage, f.confidence, f.analyzer, SINK_KEY, ArgValue.Const(algorithm), null, params, emptyList(), null)
            return algorithms(use, ref)
        }

        private fun secret(f: SecretKeyFound, ref: String, owner: Owner) {
            val ownerKind = when (owner.kind) {
                ComponentKind.LIBRARY -> "LIBRARY:${owner.library ?: owner.name}"
                else -> owner.kind.name
            }
            val props = SecretKeyProps(f.algorithm, f.secret, f.sha256IfHighEntropy, f.sinkApi, ownerKind)
            val b = builder(IdentityKeys.of(props), AssetType.SECRET_KEY)
            b.add(props, occurrence(f, ref, f.sinkApi, listOf(f.secret)))
            b.display(DisplayNames.secret(f.algorithm, f.secret.length))
        }

        private fun template(f: KeyTemplateFound, ref: String) {
            val params = sortedMapOf<String, ArgValue>()
            // A curve decides the size (F02f): the key and its algorithm come from the same facts.
            val curve = f.curve?.let { Curves.of(it) }
            if (curve == null) f.props.size?.let { params[KEY_SIZE] = ArgValue.Const(it.toString()) }
            f.curve?.let { params[CURVE] = ArgValue.Const(it) }
            if (f.curveUnread) params[CURVE] = ArgValue.Runtime
            if (f.sizes.isNotEmpty()) params[KEY_SIZES] = ArgValue.Const(f.sizes.joinToString(","))
            val use = AlgorithmUse(f.loc, f.componentHint, f.usage, f.confidence, f.analyzer, SINK_KEYGEN, ArgValue.Const(f.algorithm), null, params, emptyList(), null)
            val algKeys = algorithms(use, ref)
            val algKey = algKeys.firstOrNull() ?: IdentityKeys.algorithm(null, f.algorithm, "unknown", f.props.size, null, null, null, null, null)
            val named = f.props.copy(alias = f.alias ?: f.props.alias)
            val props = if (curve == null) named else named.copy(size = curve.bits, sizeSource = if (curve.bits != null) "observed" else "unknown")
            val b = builder(IdentityKeys.keyTemplate(props.alias, algKey), AssetType.KEY_TEMPLATE)
            b.add(props, occurrence(f, ref, null, emptyList()))
            b.display(DisplayNames.keyTemplate(props.alias))
            algKeys.forEach { b.relate(RelationKind.ALGORITHM, it) }
        }

        /** A pin from its [PinAssets] drafts (P11b): pin-db match → CA certificate, its public key and the pin. */
        private fun pin(f: PinFound, ref: String) {
            val occ = occurrence(f, ref, null, emptyList())
            val drafts = PinAssets.of(f)
            val cert = drafts.firstOrNull { it.type == AssetType.CERTIFICATE }
            val key = drafts.firstOrNull { it.type == AssetType.KEY }
            val match = f.pinDb?.match
            if (cert != null && key != null && match != null) {
                val kb = builder(key.identityKey, AssetType.KEY).add(key.props, occ)
                kb.display(DisplayNames.key(match.keyAlg, match.keySize))
                keyAlgorithm(f, ref, match.keyAlg, match.keySize.takeIf { match.curve == null }, match.curve).forEach { kb.relate(RelationKind.ALGORITHM, it) }
                val cb = builder(cert.identityKey, AssetType.CERTIFICATE).add(cert.props, occ)
                cb.display(null, fallback = match.label)
                cb.relate(RelationKind.PUBLIC_KEY, key.identityKey)
            }
            drafts.filter { it.type == AssetType.PIN }.forEach { d ->
                val pb = builder(d.identityKey, AssetType.PIN).add(d.props, occ)
                pb.display(DisplayNames.pin(f.alg))
                cert?.let { pb.pinCert = it.identityKey }
            }
        }

        private fun protocol(f: ProtocolConfigFound, ref: String) {
            val props = ProtocolProps(
                type = TLS, stack = f.stack, versions = f.versions?.distinct()?.sorted(), platformRange = f.platformRange,
                sslContextName = f.sslContextName, cipherSuites = f.cipherSuites?.distinct()?.sorted(), tlsGroups = f.tlsGroups?.distinct()?.sorted(),
                cleartextPermitted = f.cleartextPermitted, overridePins = f.overridePins, codeFindings = emptyList(),
                domains = f.domains.distinct().sorted(), appliesToStack = f.appliesToStack ?: f.stack, minExplicitVersion = f.minExplicitVersion,
                cleartextOnionOnly = if (f.cleartextPermitted == true) f.cleartextOnionOnly else null,
            )
            val b = builder(IdentityKeys.of(props), AssetType.PROTOCOL)
            b.add(props, occurrence(f, ref, f.sslContextName, emptyList()))
            b.display(DisplayNames.protocol(f.stack))
        }

        /**
         * A risky-TLS code finding (§7.1): a rule input on the default-configuration protocol asset of its stack,
         * created if absent, with the class as occurrence evidence. A capability-only finding (DEX outside the ART
         * chain) changes no asset; it is listed as a capability of its component.
         */
        private fun code(f: CodeFinding, ref: String) {
            if (f.usage == Usage.CAPABILITY) {
                components.addCapability(ref, "${CODE_LABEL}${f.code}")
                return
            }
            val props = ProtocolProps(TLS, f.stack, null, null, null, null, null, null, null, listOf(f.code), emptyList(), f.stack)
            val b = builder(IdentityKeys.of(props), AssetType.PROTOCOL)
            b.add(props, occurrence(f, ref, null, emptyList()))
            b.display(DisplayNames.protocol(f.stack))
        }

        /**
         * `--include-capabilities` (A.8): the algorithms a detected library is known to provide (`provides`) become
         * assets with a CAPABILITY occurrence of the library. Runs after every other finding: an asset the app uses
         * keeps the properties of that use. A name the normaliser does not know stays text in the library's capabilities.
         */
        private fun provided(f: LibraryFound, ref: String) = f.provides.forEach { name ->
            val use = AlgorithmUse(f.loc, f.componentHint, Usage.CAPABILITY, f.confidence, f.analyzer, SINK_PROVIDES, ArgValue.Const(name), null, sortedMapOf(), emptyList(), null)
            normaliser.normalise(use).filter { it.base != UNKNOWN_BASE }.forEach { p ->
                builder(IdentityKeys.of(p), AssetType.ALGORITHM).addProvided(p, occurrence(use, ref, null, emptyList()))
            }
        }

        // ---- helpers -------------------------------------------------------------------------------------------

        private fun occurrence(f: RawFinding, ref: String, sinkApi: String?, args: List<ArgValue>) =
            Occurrence(ref, f.loc, sinkApi, argLists.getOrPut(args) { args }, f.analyzer, f.confidence, f.usage)

        private fun builder(key: String, type: AssetType): Builder =
            builders.getOrPut(key) { Builder(key, type) }.also { if (!certain) it.doubtfulPlace = true }

        private fun inputFacts() = InputFacts(
            janus = JANUS in facts,
            debuggable = product?.debuggable ?: if (DEBUGGABLE in facts) true else null,
            minSdk = product?.minSdk,
            v1Only = V1_ONLY in facts,
            v1Sha1Only = V1_SHA1_ONLY in facts,
            v32HybridPair = V32_HYBRID_PAIR in facts,
            v32Stripped = V32_STRIPPED in facts,
            unknownSigningBlocks = unknownBlocks.sortedWith(compareBy({ it.location }, { it.detail })),
        )

        /** Final bomRefs, merged properties, relations as bomRefs, occurrence cap; then the A.2 uniqueness check. */
        private fun assets(kept: List<Builder>): List<MergedAsset> {
            val refs = kept.associate { it.key to it.bomRef() }
            BomRefs.requireUnique(refs.entries.map { it.key to it.value })
            val byKey = kept.associateBy { it.key }
            return kept.map { b ->
                var props = b.props()
                // A harmless self-signature must not speak for a signature in use (F02i); a capability proves no use.
                if (props is AlgorithmProps && RsaProof.SIGNATURE_USED in b.proofs) props = props.copy(flags = props.flags - AlgFlag.SELF_SIGNATURE)
                if (props is PinProps) props = props.copy(matchedCertRef = b.pinCert?.let { refs[it] })
                val relations = b.relations.groupBy({ it.kind }, { it.key }).mapValues { (_, keys) -> keys.mapNotNull { refs[it] }.distinct().sorted() }
                    .filterValues { it.isNotEmpty() }.toSortedMap()
                val occ = b.occurrences.sortedDistinct(ModelOrder.occurrence)
                val shown = occ.take(options.maxOccurrencesPerAsset)
                val ref = refs.getValue(b.key)
                MergedAsset(
                    ref, b.key, b.type, props, relations, shown, occ.size - shown.size, ref.split(':')[1],
                    displayName = AssetNames.of(props, keyAlgorithmBase(b, refs, byKey)),
                    proofs = b.proofs.filterKeys { it != RsaProof.SIGNATURE_USED || b.selfSigned }.mapValues { (_, all) ->
                        val places = all.sortedDistinct(ModelOrder.occurrence)
                        ProofPlaces(places.take(options.maxOccurrencesPerAsset), maxOf(0, places.size - options.maxOccurrencesPerAsset))
                    },
                    storedOnlyInLibraryOrNativeFiles = options.allPlacesSeen && !b.doubtfulPlace && b.type in MATERIAL && occ.isNotEmpty() && occ.all(::bundled),
                    rsaOnlyStored = options.allPlacesSeen && !b.doubtfulPlace && (props as? AlgorithmProps)?.taxonomy == Taxonomy.RSA && occ.isNotEmpty() && occ.all(::bundled),
                )
            }.sortedBy { it.bomRef }
        }

        /**
         * A configuration place in bundled code. Compiled app code never is, whoever the attributor names, and neither is
         * a native file of a scanned library itself: only what it brings in `libs/` or a known library's classes are.
         */
        private fun bundled(o: Occurrence): Boolean {
            if (o.usage != Usage.CONFIG || components.kind(o.componentRef) !in BUNDLED) return false
            val parts = o.loc.file.split("!/")
            if (parts.any { p -> options.compiledAppCode.any { it.matches(p) } }) return false
            return !(scannedLibrary && !o.loc.file.startsWith("libs/") && parts.any { it.endsWith(".so") })
        }

        /** Base token of a key's first related algorithm asset by bomRef order (the order the writers used before P18). */
        private fun keyAlgorithmBase(b: Builder, refs: Map<String, String>, byKey: Map<String, Builder>): String? =
            b.relations.filter { it.kind == RelationKind.ALGORITHM }.map { it.key }.filter { it in refs }.sortedBy { refs.getValue(it) }
                .firstNotNullOfOrNull { byKey[it]?.props() as? AlgorithmProps }?.base
    }

    /** A relation of a [Builder] to the asset with identity key [key]. */
    private data class Relation(val kind: RelationKind, val key: String)

    /** One asset being merged. There can be 200 000 of them, nearly all with one finding, so the lists start small. */
    private class Builder(val key: String, val type: AssetType) {
        /** The distinct properties in the order found; equal ones change nothing in [PropsMerge]. */
        private var all: MutableCollection<CryptoProps> = ArrayList(1)
        val occurrences = ArrayList<Occurrence>(1)
        val relations = ArrayList<Relation>(1)

        /** The first display name in sort order, and the first fallback name. */
        private var name: String? = null
        private var fallbackName: String? = null
        var pinCert: String? = null

        /** A finding of this asset has an owner that is only a guess (C12). */
        var doubtfulPlace = false

        /** A certificate's own self-signature is one of the places. */
        var selfSigned = false

        /** Made on the first proof: only RSA ciphers and signatures have one. */
        var proofs: Map<String, MutableList<Occurrence>> = emptyMap()
            private set

        fun prove(proof: String, o: Occurrence) {
            if (proof !in proofs) proofs = proofs + (proof to ArrayList(1))
            proofs.getValue(proof) += o
        }

        fun add(p: CryptoProps, o: Occurrence): Builder {
            if (all.size == SMALL && all !is LinkedHashSet) all = LinkedHashSet(all)
            if (p !in all) all += p
            occurrences += o
            return this
        }

        /** Adds a library capability: [p] describes the asset only when no finding does. */
        fun addProvided(p: CryptoProps, o: Occurrence) {
            if (all.isEmpty()) all += p
            occurrences += o
        }

        fun display(name: String?, fallback: String? = null) {
            this.name = listOfNotNull(this.name, name).minOrNull()
            fallbackName = listOfNotNull(fallbackName, fallback).minOrNull()
        }

        fun relate(kind: RelationKind, key: String) {
            val r = Relation(kind, key)
            if (r !in relations) relations += r
        }

        private var merged: CryptoProps? = null

        /** The merged properties; only asked for once every finding was added, and merged once. */
        fun props(): CryptoProps = merged ?: PropsMerge.merge(all.toList()).also { merged = it }

        /** A.2 bomRef from the merged properties; a certificate uses its subject CN, else its roles, else the pin-db label. */
        fun bomRef(): String {
            val p = props()
            val slug = when (p) {
                is AlgorithmProps -> DisplayNames.algorithm(p.registryName, p.raw)
                is CertificateProps -> name ?: if (p.roles.any { it == CertRole.APK_SIGNER || it == CertRole.UPLOAD_KEY }) {
                    DisplayNames.certificate(null, p.roles)
                } else {
                    fallbackName ?: DisplayNames.certificate(null, p.roles)
                }
                else -> name ?: fallbackName ?: BomRefs.prefix(type)
            }
            return BomRefs.bomRef(type, slug, key)
        }

        fun capabilityLabel(): String = when (val p = props()) {
            is AlgorithmProps -> DisplayNames.algorithm(p.registryName, p.raw)
            is ProtocolProps -> "TLS (${p.stack})"
            else -> name ?: type.name.lowercase()
        }

        private companion object {
            /** From this many distinct properties on, a hash set finds duplicates. */
            const val SMALL = 8
        }
    }

    public companion object {
        /** Sink name of a certificate's signature algorithm (`MaterialScanner.SINK_CERT` in `:analyzers`). */
        public const val SINK_CERT: String = "x509-certificate"

        /** Sink name of a key's own algorithm (normaliser: key-generation naming, §5.2). */
        public const val SINK_KEY: String = "KeyFactory.getInstance"
        public const val SINK_KEYGEN: String = "KeyGenerator.getInstance"
        public const val CODE_LABEL: String = "tls-code:"

        /** Sink name of a library's `provides` entries: no JCA type, so the name is read without a call context. */
        private const val SINK_PROVIDES = "library"
        private const val UNKNOWN_BASE = "UNKNOWN"
        private const val KEY_SIZE = "keySize"
        private const val KEY_SIZES = "keySizes"
        private const val CURVE = "curve"
        private const val PUBLIC = "public-key"
        private const val PRIVATE = "private-key"
        private const val TLS = "tls"
        private const val KEYSTORE_PREFIX = "KeyStore."
        private const val PASSWORD = "password"
        private val MATERIAL = setOf(AssetType.CERTIFICATE, AssetType.KEY, AssetType.SECRET_KEY)
        private val BUNDLED = setOf(ComponentKind.LIBRARY, ComponentKind.NATIVE_LIB, ComponentKind.PROTECTOR)

        /** Component marker of a constant key-store password (A.4 `markers`, rule `FIND-KEYSTORE-CONST-PW`). */
        public const val KEYSTORE_CONST_PW: String = "KEYSTORE_CONST_PW"

        private const val JANUS = "JANUS"
        private const val DEBUGGABLE = "DEBUGGABLE"
        private const val V1_ONLY = "V1_ONLY"
        private const val V1_SHA1_ONLY = "V1_SHA1_ONLY"
        private const val V32_HYBRID_PAIR = "V32_HYBRID_PAIR"
        private const val V32_STRIPPED = "V32_STRIPPED"

        /** At most this many findings after a certificate are searched for its signature-algorithm use (P14a order). */
        private const val PAIR_WINDOW = 3

        /**
         * The material analyzer (P14a) emits a certificate, maybe its public key, then its signature-algorithm use, at
         * one location. Index of that use per certificate index, so the certificate links to it instead of a copy.
         */
        private fun signatureUses(findings: List<AttributedFinding>): Map<Int, Int> {
            val out = mutableMapOf<Int, Int>()
            findings.forEachIndexed { i, a ->
                val c = a.finding as? CertificateFound ?: return@forEachIndexed
                val sig = c.details?.signatureAlgorithm ?: return@forEachIndexed
                val end = minOf(findings.size, i + 1 + PAIR_WINDOW)
                (i + 1 until end).firstOrNull { j ->
                    val u = findings[j].finding as? AlgorithmUse
                    u != null && u.loc == c.loc && u.sinkApi == SINK_CERT && AlgFlag.SIGNATURE_CONTEXT in u.flags && (u.rawAlgorithm as? ArgValue.Const)?.v == sig
                }?.let { out[i] = it }
            }
            return out
        }

        private fun keyKind(role: CertRole): KeyKind = when (role) {
            CertRole.APK_SIGNER -> KeyKind.SIGNING_KEY
            CertRole.UPLOAD_KEY -> KeyKind.UPLOAD_KEY
            CertRole.PINNED -> KeyKind.PINNED_KEY_HASH
            else -> KeyKind.EMBEDDED
        }

        /** RSA and DSA sizes come from the key; an EC key's size is its curve's. */
        private fun keySize(k: KeyFacts): Int? = k.size ?: k.curve?.let { Curves.of(it)?.bits }

    }
}
