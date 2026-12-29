package dev.cbomatic.engine.policy

import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateProps
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Hndl
import dev.cbomatic.api.IdentityKeys
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.KeyTemplateProps
import dev.cbomatic.api.PinProps
import dev.cbomatic.api.Provenance
import dev.cbomatic.api.ProtocolProps
import dev.cbomatic.api.RelationKind
import dev.cbomatic.api.SecretKeyProps
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.merge.ComponentFacts
import dev.cbomatic.engine.merge.InputFacts
import dev.cbomatic.engine.merge.MergedAsset

/** The `input.` and `signing.` keys (A.4) shared by asset and component subjects. */
internal fun InputFacts.field(key: String): Any? = when (key) {
    "input.janus" -> janus
    "input.debuggable" -> debuggable
    "input.minSdk" -> minSdk?.toLong()
    "input.v1Only" -> v1Only
    "input.v1Sha1Only" -> v1Sha1Only
    "signing.v32.hybridPair" -> v32HybridPair
    "signing.v32.stripped" -> v32Stripped
    else -> null
}

/** An asset as the match language sees it (A.4 match keys, Appendix C field names). */
internal class AssetSubject(
    private val a: MergedAsset,
    private val byRef: Map<String, MergedAsset>,
    private val input: InputFacts,
    private val kindOf: (String) -> ComponentKind,
) : MatchSubject {
    override val usages: Set<Usage> = a.occurrences.map { it.usage }.toSet()

    override fun field(key: String): Any? {
        if (key.startsWith("input.") || key.startsWith("signing.")) return input.field(key)
        common(key)?.let { return it }
        return when (val p = a.props) {
            is AlgorithmProps -> algorithm(p, key)
            is CertificateProps -> certificate(p, key)
            is KeyProps -> when (key) {
                "keyKind" -> p.keyKind.name
                "privateKeyShipped" -> p.privateKeyShipped
                "size" -> p.size?.toLong()
                else -> null
            }
            is SecretKeyProps -> when (key) {
                "entropy" -> p.secret.entropy.name
                "length" -> p.secret.length.toLong()
                else -> null
            }
            is KeyTemplateProps -> if (key == "alias") p.alias else null
            is PinProps -> when (key) {
                "alg" -> p.alg
                "pinSetSize" -> p.pinSetSize.toLong()
                "expiration" -> p.expiration
                "source" -> p.source
                "base64" -> p.base64
                else -> null
            }
            is ProtocolProps -> protocol(p, key)
        }
    }

    private fun common(key: String): Any? = when (key) {
        "assetType" -> a.type.name
        "owners" -> a.occurrences.map { kindOf(it.componentRef).name }.distinct().sorted()
        "name" -> (a.props as? AlgorithmProps)?.let { it.registryName ?: it.raw } ?: a.name
        "provenanceConflict" -> a.provenance.values.any { it == Provenance.CONFLICT }
        else -> null
    }

    private fun algorithm(p: AlgorithmProps, key: String): Any? = when (key) {
        "base" -> p.base
        "family" -> p.family
        "taxonomy" -> p.taxonomy.name
        "primitive" -> p.primitive
        "mode" -> p.mode
        "padding" -> p.padding
        "keySize" -> p.keySize?.toLong()
        // Only an asset with a list of possible sizes (F02a) has these three.
        "keySizeMin" -> sizes(p)?.mapNotNull { it.toLongOrNull() }?.minOrNull()
        "keySizeMax" -> sizes(p)?.mapNotNull { it.toLongOrNull() }?.maxOrNull()
        "keySizeUnknown" -> sizes(p)?.any { it.toLongOrNull() == null }
        "curve" -> p.curve?.substringAfter('/')
        "digest" -> p.digest
        "mgfDigest" -> p.mgfDigest
        "tagLengthBits" -> p.tagLengthBits?.toLong()
        "iterations" -> p.iterations?.toLong()
        "functions" -> p.functions
        "purpose" -> p.purpose?.name
        "provider" -> p.provider
        "flags" -> p.flags.map { it.name }
        "raw" -> p.raw
        else -> null
    }

    private fun sizes(p: AlgorithmProps): List<String>? = p.properties[IdentityKeys.KEY_SIZES]?.split(',')

    private fun certificate(p: CertificateProps, key: String): Any? = when (key) {
        "roles" -> p.roles.map { it.name }
        "caRole" -> p.caRole.name
        "publicKey.taxonomy" -> publicKeyAlgorithm()?.taxonomy?.name
        "publicKey.curve" -> publicKey()?.curve ?: publicKeyAlgorithm()?.curve?.substringAfter('/')
        "publicKey.size" -> (publicKey()?.size ?: publicKeyAlgorithm()?.keySize)?.toLong()
        "pinnedOrAnchored" -> CertRole.PINNED in p.roles || CertRole.TRUST_ANCHOR in p.roles
        "inPublicRootStore" -> p.inPublicRootStore
        "notAfter" -> p.notAfter
        "debugSigner" -> p.debugSigner
        else -> null
    }

    private fun protocol(p: ProtocolProps, key: String): Any? = when (key) {
        "type" -> p.type
        "stack" -> p.stack
        "versions" -> p.versions
        "minExplicitVersion" -> p.minExplicitVersion
        "cipherSuites" -> p.cipherSuites
        "tlsGroups" -> p.tlsGroups
        "cleartextPermitted" -> p.cleartextPermitted
        "cleartextOnionOnly" -> p.cleartextOnionOnly
        "overridePins" -> p.overridePins
        "codeFindings" -> p.codeFindings
        else -> null
    }

    private fun publicKeyAsset(): MergedAsset? = a.relations[RelationKind.PUBLIC_KEY]?.firstNotNullOfOrNull { byRef[it] }

    private fun publicKey(): KeyProps? = publicKeyAsset()?.props as? KeyProps

    private fun publicKeyAlgorithm(): AlgorithmProps? =
        publicKeyAsset()?.relations?.get(RelationKind.ALGORITHM)?.firstNotNullOfOrNull { byRef[it]?.props as? AlgorithmProps }

    companion object {
        /** `cbomatic:hndlExposure` of an asset: the algorithm's value; TLS key exchange is always exposed (§5.2). */
        fun hndl(a: MergedAsset): Hndl = when (val p = a.props) {
            is AlgorithmProps -> p.hndl
            is ProtocolProps -> Hndl.YES
            else -> Hndl.UNKNOWN
        }

        fun isPlatformProtocol(a: MergedAsset): Boolean = a.type == AssetType.PROTOCOL && (a.props as ProtocolProps).stack == PLATFORM
        private const val PLATFORM = "platform"
    }
}

/** A component as the `componentNote` rules see it (A.4: `library`, `version`, `ecosystem`, `markers`). */
internal class ComponentSubject(private val c: ComponentFacts, private val input: InputFacts) : MatchSubject {
    override val usages: Set<Usage> = emptySet()

    override fun field(key: String): Any? = when (key) {
        "library" -> c.library
        "version" -> c.component.version
        "ecosystem" -> c.component.ecosystem
        "markers" -> c.markers
        else -> input.field(key)
    }
}
