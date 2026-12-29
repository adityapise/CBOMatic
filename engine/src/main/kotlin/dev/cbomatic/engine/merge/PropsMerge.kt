package dev.cbomatic.engine.merge

import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.CertificateProps
import dev.cbomatic.api.CryptoProps
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.KeyTemplateProps
import dev.cbomatic.api.PinProps
import dev.cbomatic.api.ProtocolProps
import dev.cbomatic.api.Purpose
import dev.cbomatic.api.SecretKeyProps
import dev.cbomatic.engine.normalise.Normaliser
import java.util.Locale
import java.util.SortedMap

/**
 * Merges the properties of findings that share one identity key (§6.2: one asset, many occurrences). Identity fields are
 * equal by construction; the other fields are combined deterministically and conservatively, so that a rule that
 * would hit one of the findings still hits the asset:
 * - lists: union, sorted;
 * - "risk" flags (`cleartextPermitted`, `overridePins`, `privateKeyShipped`, `debugSigner`): true if any is true;
 * - numbers a rule compares downwards (`iterations`, `tagLengthBits`, `pinSetSize`, `expiration`): the lowest;
 * - digest purpose: SIGNATURE > KEY_DERIVATION > INTEGRITY > UNKNOWN > CACHE_KEY (cache key only if every use is one);
 * - other single values: the first non-null in sorted order.
 * `hndl` is recomputed from the merged functions (§5.2).
 */
internal object PropsMerge {
    fun merge(all: List<CryptoProps>): CryptoProps {
        val first = all.first()
        if (all.size == 1) return first
        return when (first) {
            is AlgorithmProps -> algorithm(all.filterIsInstance<AlgorithmProps>())
            is CertificateProps -> certificate(all.filterIsInstance<CertificateProps>())
            is KeyProps -> key(all.filterIsInstance<KeyProps>())
            is SecretKeyProps -> first
            is KeyTemplateProps -> template(all.filterIsInstance<KeyTemplateProps>())
            is PinProps -> pin(all.filterIsInstance<PinProps>())
            is ProtocolProps -> protocol(all.filterIsInstance<ProtocolProps>())
        }
    }

    private fun algorithm(a: List<AlgorithmProps>): AlgorithmProps {
        val functions = a.flatMap { it.functions }.distinct().sorted()
        val first = a.first()
        return first.copy(
            tagLengthBits = a.mapNotNull { it.tagLengthBits }.minOrNull(),
            iterations = a.mapNotNull { it.iterations }.minOrNull(),
            functions = functions,
            purpose = a.map { it.purpose }.minByOrNull { PURPOSE_ORDER.indexOf(it) },
            provider = firstOf(a.map { it.provider }),
            hndl = Normaliser.hndl(first.primitive, functions),
            flags = a.flatMap { it.flags }.distinct().sorted(),
            keySizeSource = if (a.any { it.keySizeSource == OBSERVED }) OBSERVED else firstOf(a.map { it.keySizeSource }),
            properties = properties(a),
        )
    }

    /**
     * The first value of each property. Different raw curve names are all listed, `unknown` for a part that names none:
     * one name must not speak for a key with another curve or one that cannot be read (F02f).
     */
    private fun properties(a: List<AlgorithmProps>): SortedMap<String, String> {
        val all = a.reversed().fold(sortedMapOf<String, String>()) { m, p -> m.apply { putAll(p.properties) } }
        val curves = a.map { it.properties[Normaliser.RAW_CURVE] }.distinct()
        if (curves.size > 1) {
            val names = curves.filterNotNull().sorted()
            val open = null in curves || names.size > MAX_RAW_CURVES
            all[Normaliser.RAW_CURVE] = (names.take(MAX_RAW_CURVES) + listOfNotNull("unknown".takeIf { open })).joinToString(",")
        }
        return all
    }

    private fun certificate(c: List<CertificateProps>): CertificateProps {
        val withDer = c.firstOrNull { !it.fromPinDbOnly } ?: c.first()
        return withDer.copy(
            roles = c.flatMap { it.roles }.distinct().sorted(),
            fileExtension = firstOf(c.map { it.fileExtension }),
            extensions = c.map { it.extensions }.maxByOrNull { it.size }.orEmpty(),
            inPublicRootStore = c.mapNotNull { it.inPublicRootStore }.let { if (it.isEmpty()) null else it.any { v -> v } },
            pinDbLabel = firstOf(c.map { it.pinDbLabel }),
            debugSigner = c.any { it.debugSigner },
            fromPinDbOnly = c.all { it.fromPinDbOnly },
            serialHex = withDer.serialHex ?: firstOf(c.map { it.serialHex }),
        )
    }

    private fun key(k: List<KeyProps>): KeyProps = k.first().copy(
        size = k.firstNotNullOfOrNull { it.size },
        curve = firstOf(k.map { it.curve }),
        keyKind = k.minOf { it.keyKind },
        securedBy = firstOf(k.map { it.securedBy }),
        privateKeyShipped = k.any { it.privateKeyShipped },
    )

    private fun template(t: List<KeyTemplateProps>): KeyTemplateProps = t.first().copy(
        size = t.firstNotNullOfOrNull { it.size },
        sizeSource = if (t.any { it.sizeSource == OBSERVED }) OBSERVED else t.first().sizeSource,
        purposes = t.flatMap { it.purposes }.distinct().sorted(),
        blockModes = t.flatMap { it.blockModes }.distinct().sorted(),
        paddings = t.flatMap { it.paddings }.distinct().sorted(),
        digests = t.flatMap { it.digests }.distinct().sorted(),
        strongBox = anyTrue(t.map { it.strongBox }),
        userAuthRequired = anyTrue(t.map { it.userAuthRequired }),
        unlockedDeviceRequired = anyTrue(t.map { it.unlockedDeviceRequired }),
        attestation = anyTrue(t.map { it.attestation }),
    )

    private fun pin(p: List<PinProps>): PinProps = p.first().copy(
        hosts = p.flatMap { it.hosts }.distinct().sorted(),
        source = p.map { it.source }.minOf { it },
        expiration = p.mapNotNull { it.expiration }.minOrNull(),
        pinSetId = p.map { it.pinSetId }.minOf { it },
        pinSetSize = p.minOf { it.pinSetSize },
        matchedCertRef = firstOf(p.map { it.matchedCertRef }),
        pinDbText = firstOf(p.map { it.pinDbText }),
    )

    private fun protocol(p: List<ProtocolProps>): ProtocolProps = p.first().copy(
        platformRange = firstOf(p.map { it.platformRange }),
        sslContextName = firstOf(p.map { it.sslContextName }),
        tlsGroups = p.mapNotNull { it.tlsGroups }.let { if (it.isEmpty()) null else it.flatten().distinct().sorted() },
        cleartextPermitted = anyTrue(p.map { it.cleartextPermitted }),
        overridePins = anyTrue(p.map { it.overridePins }),
        codeFindings = p.flatMap { it.codeFindings }.distinct().sorted(),
        domains = p.flatMap { it.domains }.distinct().sorted(),
        minExplicitVersion = p.mapNotNull { it.minExplicitVersion }.minByOrNull { ProtocolVersions.rank(it) ?: Int.MAX_VALUE },
        cleartextOnionOnly = p.filter { it.cleartextPermitted == true }.let { open -> if (open.isEmpty()) null else open.all { it.cleartextOnionOnly == true } },
    )

    /** True if any is true, false if all known are false, null if none is known. */
    private fun anyTrue(v: List<Boolean?>): Boolean? = v.filterNotNull().let { if (it.isEmpty()) null else it.any { b -> b } }

    private fun firstOf(v: List<String?>): String? = v.filterNotNull().minOrNull()

    private const val OBSERVED = "observed"

    /** A file with many curve names cannot grow the text. */
    private const val MAX_RAW_CURVES = 8
    private val PURPOSE_ORDER: List<Purpose?> = listOf(Purpose.SIGNATURE, Purpose.KEY_DERIVATION, Purpose.INTEGRITY, Purpose.UNKNOWN, null, Purpose.CACHE_KEY)
}

/** TLS/SSL protocol version order of A.4: `SSLv3 < 1.0 < 1.1 < 1.2 < 1.3`. */
public object ProtocolVersions {
    private val RANKS = mapOf(
        "sslv3" to 0, "ssl3" to 0, "3.0" to 0,
        "tlsv1" to 1, "tlsv1.0" to 1, "tls1.0" to 1, "1.0" to 1,
        "tlsv1.1" to 2, "tls1.1" to 2, "1.1" to 2,
        "tlsv1.2" to 3, "tls1.2" to 3, "1.2" to 3,
        "tlsv1.3" to 4, "tls1.3" to 4, "1.3" to 4,
    )

    /** The rank of [version] in A.4 order, or null for an unknown spelling. */
    public fun rank(version: String): Int? = RANKS[version.trim().lowercase(Locale.ROOT)]
}
