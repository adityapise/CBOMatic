package dev.cbomatic.outputs.csv

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.Asset
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.CertificateProps
import dev.cbomatic.api.Component
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.FieldPath
import dev.cbomatic.api.IdentityKeys
import dev.cbomatic.api.KeyKind
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.KeyTemplateProps
import dev.cbomatic.api.ModelOrder
import dev.cbomatic.api.ModelOrder.sortedDistinct
import dev.cbomatic.api.Occurrence
import dev.cbomatic.api.PinProps
import dev.cbomatic.api.ProtocolProps
import dev.cbomatic.api.Provenance
import dev.cbomatic.api.RelationKind
import dev.cbomatic.api.RuleHit
import dev.cbomatic.api.SecretKeyProps
import dev.cbomatic.api.Status
import dev.cbomatic.api.Usage
import dev.cbomatic.outputs.report.RsaText
import dev.cbomatic.outputs.sanitise.Sanitiser
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale

/** CERT-In Table 9 groups in Table 9 order; [layoutName] is the group name in the layout file. */
public enum class Table9Group(public val layoutName: String) {
    ALGORITHMS("Algorithms"),
    KEYS("Keys"),
    PROTOCOLS("Protocols"),
    CERTIFICATES("Certificates"),
}

/**
 * One asset as a Table 9 row. [table9] holds the cells of the Table 9 fields in layout order; [cbomatic] the
 * `[CBOMatic]` cells that follow (Source, Coverage, and Key kind for keys); [full] the `--submission-columns full`
 * cells; [foundIn] the last cell of the key and certificate tables (C12). Input-derived parts are capped; CSV cell
 * escaping happens when the file is written.
 */
public data class Table9Row(
    val asset: Asset,
    val name: String,
    val table9: List<String>,
    val cbomatic: List<String>,
    val full: List<String>,
    val foundIn: List<String> = emptyList(),
)

/**
 * Builds the Table 9 rows of an Inventory (§8.3, A.7): which assets go to which group, the cell values with their
 * fallback texts and footnote codes, and the A.7 row order.
 */
public class Table9Rows(private val ctx: OutputContext) {
    private val inv = ctx.inventory
    private val words = ctx.words
    internal val fallback = ctx.fallback
    internal val library: Boolean = words.library
    private val byRef: Map<String, Asset> = inv.assets.associateBy { it.bomRef }
    private val components: Map<String, Component> = inv.components.associateBy { it.ref }

    /** Assets related to [a] with [kind], in relation order (bomRef); unknown refs are skipped. */
    public fun related(a: Asset, kind: RelationKind): List<Asset> = a.relations[kind].orEmpty().mapNotNull { byRef[it] }

    /** Coverage level printed in every row's `[CBOMatic] Coverage`. */
    public val coverage: String = inv.coverage.level.name

    /** Rows of [group], in A.7 order (Name, then bomRef, both lower-cased with `Locale.ROOT`). */
    public fun rows(group: Table9Group): List<Table9Row> = sequence(group).toList()

    /** [rows], built one at a time: the cells of tens of thousands of rows are never in memory together. */
    public fun sequence(group: Table9Group): Sequence<Table9Row> =
        inv.assets.filter { isIn(group, it) }.sortedWith(ROW_ORDER).asSequence().map { row(group, it) }

    /** Number of [rows] of [group]. */
    public fun count(group: Table9Group): Int = inv.assets.count { isIn(group, it) }

    private fun isIn(group: Table9Group, a: Asset): Boolean = groupOf(a) == group && listed(a)

    /** A.7 empty-group row text (P15): `No <group> found in analysed code (coverage: <LEVEL>, <share>% of code bytes).` */
    public fun emptyText(group: Table9Group): String = CoverageNotes.emptyGroup(group.layoutName, inv.coverage)

    /** File name of [group] from the layout (`certin-algorithms.csv`, …). */
    public fun fileName(group: Table9Group): String = ctx.layout.group(group.layoutName).file

    /** Header of the group's CSV: Table 9 fields, then `[CBOMatic]` columns, then the full columns if selected. */
    public fun header(group: Table9Group): List<String> {
        val fields = ctx.layout.group(group.layoutName).fields
        val own = listOf(CsvLayout.SOURCE, CsvLayout.COVERAGE) + if (group == Table9Group.KEYS) listOf(CsvLayout.KEY_KIND) else emptyList()
        val full = if (ctx.submissionColumns == SubmissionColumns.FULL) CsvLayout.FULL_COLUMNS else emptyList()
        return fields + own + full + if (hasFoundIn(group)) listOf(CsvLayout.FOUND_IN) else emptyList()
    }

    private fun hasFoundIn(group: Table9Group): Boolean = group == Table9Group.KEYS || group == Table9Group.CERTIFICATES

    /** How many [rows] of [group] are marked as only stored in bundled code (C12). */
    internal fun bundled(group: Table9Group): Int = inv.assets.count { isIn(group, it) && it.storedOnlyInLibraryOrNativeFiles }

    /** True when any listed asset carries the mark. */
    internal val anyBundled: Boolean get() = Table9Group.entries.any { bundled(it) > 0 }

    /** F02m: the words for the rows of shipped private keys, and the sizes of the RSA ones. */
    internal val keyWarnings: Map<String, String> by lazy { RsaText.keyWarnings(inv.assets) }
    internal val shippedRsaSizes: Set<Int> by lazy { RsaText.shippedSizes(inv.assets) }

    /** `Certificates: 24`, with `, of which 23 only stored in library or native files` when the mark is on any of them. */
    internal fun countText(group: Table9Group): String {
        val marked = bundled(group)
        return "${group.layoutName}: ${count(group)}" + if (marked > 0) ", of which $marked $ONLY_BUNDLED" else ""
    }

    /** What the mark means, said once beside the tables that carry it. */
    internal val bundledNote: String
        get() = "\"Only stored in library or native files\" (usage $CONTAINED) means: found only in library or native files. " +
            "The scan does not show whether the ${words.noun} uses it. A native file can be the vendor's own code."

    /** [bundledNote] as a CSV notice row, only when [marked]. */
    internal fun bundledNotice(marked: Boolean = anyBundled): List<List<String>> = if (marked) listOf(listOf("# $bundledNote")) else emptyList()

    /** Owning component names of [a] (non-CAPABILITY occurrences, all if none), sorted; APP shows the app label. */
    public fun owners(a: Asset): List<String> =
        evidenceOccurrences(a).map { ownerName(it.componentRef) }.distinct().sorted()

    /** The components that use [a], by ref: the same occurrences as [owners]. */
    internal fun ownerRefs(a: Asset): List<String> = evidenceOccurrences(a).map { it.componentRef }.distinct().sorted()

    /** Distinct usage kinds of [a], sorted; a marked asset is `CONTAINED`, not `CONFIG`: nothing shows it is set up (C12). */
    public fun usages(a: Asset): List<String> = a.occurrences.map {
        if (a.storedOnlyInLibraryOrNativeFiles && it.usage == Usage.CONFIG) CONTAINED else it.usage.name
    }.distinct().sorted()

    /** Distinct confidences of [a], sorted. */
    public fun confidences(a: Asset): List<String> = a.occurrences.map { it.confidence.name }.distinct().sorted()

    /** A.7 evidence: the first 3 occurrences by sort order, then ` (+n more)` (omitted occurrences count). */
    public fun evidence(a: Asset): String {
        val shown = a.occurrences.take(EVIDENCE_SHOWN).joinToString("; ") { location(it) }
        val more = a.occurrences.size - minOf(a.occurrences.size, EVIDENCE_SHOWN) + a.occurrencesOmitted
        return if (more > 0) "$shown (+$more more)" else shown
    }

    /** F02b: ` Use not known at: …` for the QV-RSA hit of an asset with such places, else empty. */
    internal fun useNotKnown(a: Asset, h: RuleHit): String = if (h.ruleId != QV_RSA || a.rsaUseNotKnownAt.isEmpty()) {
        ""
    } else {
        " Use not known at: ${useNotKnownPlaces(a)}."
    }

    internal fun useNotKnownPlaces(a: Asset): String =
        evidence(a.copy(occurrences = a.rsaUseNotKnownAt, occurrencesOmitted = a.rsaUseNotKnownOmitted))

    /**
     * F02b: a weak entry whose weak hits are all proven at some places only shows just those places in the full columns.
     * The other places stay in findings.csv and the report, and a check among them is named below the table.
     */
    private fun proving(a: Asset): Asset {
        val weak = a.ruleHits.filter { it.ruleId.startsWith(WEAK_PREFIX) }
        if (a.status != Status.WEAK_NOW || weak.isEmpty() || weak.any { it.places.isEmpty() }) return a
        return a.copy(occurrences = weak.flatMap { it.places }.sortedDistinct(ModelOrder.occurrence), occurrencesOmitted = weak.maxOf { it.placesOmitted })
    }

    /** Display name of a component ref; the app label for the APP component; the ref itself if unknown. */
    public fun ownerName(ref: String): String {
        val c = components[ref] ?: return Sanitiser.cap(ref)
        return Sanitiser.cap(if (c.kind == ComponentKind.APP) ctx.appLabel ?: c.name else c.name)
    }

    private fun row(group: Table9Group, a: Asset): Table9Row {
        val name = Sanitiser.cap(a.name)
        val cells = when (group) {
            Table9Group.ALGORITHMS -> algorithm(a, name, a.props as AlgorithmProps)
            Table9Group.KEYS -> key(a, name)
            Table9Group.PROTOCOLS -> protocol(name, a.props as ProtocolProps)
            Table9Group.CERTIFICATES -> certificate(a, name, a.props as CertificateProps)
        }
        val own = listOf(source(a), coverage) + if (group == Table9Group.KEYS) listOf(keyKind(a)) else emptyList()
        val full = if (ctx.submissionColumns == SubmissionColumns.FULL) full(a) else emptyList()
        val foundIn = if (!hasFoundIn(group)) {
            emptyList()
        } else {
            listOf(if (a.storedOnlyInLibraryOrNativeFiles) owners(a).joinToString("; ") else "")
        }
        return Table9Row(a, name, cells, own, full, foundIn)
    }

    private fun algorithm(a: Asset, name: String, p: AlgorithmProps): List<String> = listOf(
        name,
        ALGORITHM,
        Sanitiser.cap(p.primitive),
        p.mode?.let { Sanitiser.cap(it) + onDevice(AlgFlag.DEFAULTED_MODE in p.flags) } ?: if (modeExpected(p)) fallback.NOT_DETERMINED else fallback.NA,
        p.functions.takeIf { it.isNotEmpty() }?.joinToString("; ") { Sanitiser.cap(it) } ?: fallback.RUNTIME,
        p.classicalLevel?.toString() ?: if (severalSizesRead(p)) SEVERAL_SIZES else fallback.NOT_DETERMINED,
        p.oid?.let { Sanitiser.cap(it) } ?: fallback.NA,
        owners(a).joinToString("; "),
    )

    /** A block cipher that encrypts or decrypts always has a mode: one that is missing was not read. */
    private fun modeExpected(p: AlgorithmProps): Boolean = p.primitive == "block-cipher" && p.functions.any { it == "encrypt" || it == "decrypt" }

    /** F02b: the code can use several sizes and every one was read, so nothing is unknown and F2 would be wrong. */
    private fun severalSizesRead(p: AlgorithmProps): Boolean {
        val sizes = p.properties[IdentityKeys.KEY_SIZES]?.split(',') ?: return false
        return sizes.size > 1 && sizes.all { it.toIntOrNull() != null }
    }

    /** A library's platform default is not one value: the cell says so next to the value the rule pack assumes. */
    private fun onDevice(defaulted: Boolean): String =
        if (defaulted && words.library) " (platform default: ${Words.PLATFORM_DEPENDS})" else ""

    private fun key(a: Asset, name: String): List<String> {
        val p = a.props
        val template = p is KeyTemplateProps
        val unknownDate = if (template) fallback.PER_DEVICE else fallback.DECLARE
        val id = when (p) {
            is KeyTemplateProps -> p.alias?.let { Sanitiser.cap(it) }
            is PinProps -> p.hosts.takeIf { it.isNotEmpty() }?.joinToString("; ") { Sanitiser.cap(it) }
            else -> null
        } ?: declared(a, ID) ?: fallback.DECLARE
        val size = when (p) {
            is KeyProps -> p.size?.toString() ?: fallback.RUNTIME
            is SecretKeyProps -> (p.secret.length * BITS_PER_BYTE).toString()
            is KeyTemplateProps -> p.size?.let { it.toString() + onDevice(p.sizeSource == "default") } ?: fallback.RUNTIME
            is PinProps -> fallback.PIN_KEY_SIZE
            else -> fallback.RUNTIME
        }
        return listOf(
            name,
            KEY,
            id,
            declared(a, STATE) ?: unknownDate,
            size,
            declared(a, CREATION) ?: unknownDate,
            declared(a, ACTIVATION) ?: unknownDate,
        )
    }

    private fun protocol(name: String, p: ProtocolProps): List<String> = listOf(
        name,
        PROTOCOL,
        p.versions?.takeIf { it.isNotEmpty() }?.let { listed(it) } ?: fallback.platformVersions(p.platformRange?.let { Sanitiser.cap(it) }),
        p.cipherSuites?.takeIf { it.isNotEmpty() }?.let { listed(it) } ?: fallback.PLATFORM_DEFAULT,
        fallback.NA,
    )

    /** Protocol values; a library's file does not show the analyzers' marker word for "set at run time". */
    private fun listed(values: List<String>): String =
        values.map { if (words.library && it == RUNTIME_MARKER) fallback.RUNTIME else Sanitiser.cap(it) }.distinct().joinToString("; ")

    private fun certificate(a: Asset, name: String, p: CertificateProps): List<String> = listOf(
        name,
        CERTIFICATE,
        p.subject?.let { Sanitiser.cap(it) } ?: "",
        p.issuer?.let { Sanitiser.cap(it) } ?: "",
        p.notBefore?.let { date(it) } ?: "",
        p.notAfter?.let { date(it) } ?: "",
        related(a, RelationKind.SIGNATURE_ALG).joinToString("; ") { signatureAlgorithm(it) },
        related(a, RelationKind.PUBLIC_KEY).joinToString("; ") { publicKey(it) },
        X509,
        p.fileExtension?.let { Sanitiser.cap(it) } ?: if (p.fromPinDbOnly) fallback.PIN_CERT_EXTENSION else fallback.SIGNING_BLOCK,
    )

    /** `SHA256withRSA (1.2.840.113549.1.1.11)`. */
    private fun signatureAlgorithm(alg: Asset): String {
        val p = alg.props as? AlgorithmProps ?: return Sanitiser.cap(alg.name)
        val label = Sanitiser.cap(p.raw.ifBlank { alg.name })
        val oid = p.oid?.takeIf { it != p.raw }
        return if (oid != null) "$label (${Sanitiser.cap(oid)})" else label
    }

    /** `RSA-2048 public key, SHA-256 fp <hex>`. */
    private fun publicKey(key: Asset): String {
        val p = key.props as? KeyProps ?: return Sanitiser.cap(key.name)
        val alg = related(key, RelationKind.ALGORITHM).firstOrNull()?.let { Sanitiser.cap(it.name) }
        val kind = p.keyType.replace('-', ' ')
        val label = if (alg != null) "$alg $kind" else kind
        return p.spkiSha256?.let { "$label, SHA-256 fp ${Sanitiser.cap(it)}" } ?: label
    }

    private fun keyKind(a: Asset): String = when (val p = a.props) {
        is KeyProps -> keyKindText(p.keyKind) + keyWarnings[a.bomRef]?.let { "; $it" }.orEmpty()
        is SecretKeyProps -> keyKindText(KeyKind.HARDCODED_SECRET)
        is KeyTemplateProps -> keyKindText(KeyKind.DEVICE_GENERATED_TEMPLATE)
        is PinProps -> keyKindText(KeyKind.PINNED_KEY_HASH)
        else -> ""
    }

    private fun full(a: Asset): List<String> {
        val at = proving(a)
        return listOf(
            a.status.name,
            a.quantumStatus.name,
            a.ruleHits.minByOrNull { it.severity.ordinal }?.severity?.name ?: "",
            a.ruleHits.map { actionOwner(it.actionOwner) }.distinct().sorted().joinToString("; "),
            a.ruleHits.map { it.ruleId }.distinct().sorted().joinToString("; "),
            owners(at).joinToString("; "),
            usages(at).joinToString("; "),
            confidences(at).joinToString("; "),
            evidence(at),
            a.bomRef,
        )
    }

    /** The declared supplement value of [field] when no observed value exists (DECLARED); CONFLICT keeps the observed one. */
    private fun declared(a: Asset, field: FieldPath): String? =
        a.declared[field]?.takeIf { a.provenance[field] != Provenance.CONFLICT }?.let { Sanitiser.cap(it) }

    private fun location(o: Occurrence): String = buildString {
        append(Sanitiser.cap(o.loc.file))
        o.loc.symbol?.let { append(' ').append(Sanitiser.cap(it)) }
        o.loc.offset?.let { append(" @").append(it) }
    }

    private fun evidenceOccurrences(a: Asset): List<Occurrence> =
        a.occurrences.filter { it.usage != Usage.CAPABILITY }.ifEmpty { a.occurrences }

    public companion object {
        private const val QV_RSA = "QV-RSA"
        private const val SEVERAL_SIZES = "not determined (more than one possible key size)"
        private const val WEAK_PREFIX = "WEAK-"
        private const val RUNTIME_MARKER = "runtime"
        private const val CONTAINED = "CONTAINED"
        internal const val ONLY_BUNDLED: String = "only stored in library or native files"
        private const val ALGORITHM = "algorithm"
        private const val KEY = "key"
        private const val PROTOCOL = "protocol"
        private const val CERTIFICATE = "certificate"
        private const val X509 = "X.509"
        private const val BITS_PER_BYTE = 8
        private const val EVIDENCE_SHOWN = 3
        private val ID = FieldPath("relatedCryptoMaterialProperties.id")
        private val STATE = FieldPath("relatedCryptoMaterialProperties.state")
        private val CREATION = FieldPath("relatedCryptoMaterialProperties.creationDate")
        private val ACTIVATION = FieldPath("relatedCryptoMaterialProperties.activationDate")
        private val DATE: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.ROOT).withZone(ZoneOffset.UTC)

        /** A.7 row order: Name, then bomRef, both lower-cased with `Locale.ROOT`; raw bomRef last for a total order. */
        internal val ROW_ORDER: Comparator<Asset> =
            compareBy<Asset> { Sanitiser.cap(it.name).lowercase(Locale.ROOT) }.thenBy { it.bomRef.lowercase(Locale.ROOT) }.thenBy { it.bomRef }

        /** The group an asset is listed in; a pin that matched the pin-db is listed through its CA certificate row (null). */
        public fun groupOf(a: Asset): Table9Group? = when (a.type) {
            AssetType.ALGORITHM -> Table9Group.ALGORITHMS
            AssetType.KEY, AssetType.SECRET_KEY, AssetType.KEY_TEMPLATE -> Table9Group.KEYS
            AssetType.PIN -> if ((a.props as? PinProps)?.matchedCertRef == null) Table9Group.KEYS else null
            AssetType.PROTOCOL -> Table9Group.PROTOCOLS
            AssetType.CERTIFICATE -> Table9Group.CERTIFICATES
        }

        /** CAPABILITY-only assets are never in Table 9 (§5.1.3); an asset with a CALLED/CONFIG occurrence, or none, is. */
        public fun listed(a: Asset): Boolean = a.occurrences.isEmpty() || a.occurrences.any { it.usage != Usage.CAPABILITY }

        /** A.7 `[CBOMatic] Source`: the asset's worst field provenance. */
        public fun source(a: Asset): String {
            val values = a.provenance.values
            return when {
                Provenance.CONFLICT in values -> "conflict"
                values.isNotEmpty() && a.occurrences.isEmpty() && values.all { it == Provenance.DECLARED } -> "declared"
                values.any { it == Provenance.DECLARED || it == Provenance.OBSERVED_AND_DECLARED } -> "observed+declared"
                else -> "observed"
            }
        }

        /** Kebab-case action owner (`vendor-now`). */
        public fun actionOwner(o: ActionOwner): String = o.name.lowercase(Locale.ROOT).replace('_', '-')

        /** A.7 key kind text. */
        public fun keyKindText(k: KeyKind): String = when (k) {
            KeyKind.EMBEDDED -> "embedded"
            KeyKind.HARDCODED_SECRET -> "hard-coded secret"
            KeyKind.DEVICE_GENERATED_TEMPLATE -> "device-generated template"
            KeyKind.SIGNING_KEY -> "signing key"
            KeyKind.UPLOAD_KEY -> "upload key (not the app-signing key)"
            KeyKind.PINNED_KEY_HASH -> "pinned key (hash only)"
        }

        /** `yyyy-MM-dd'T'HH:mm:ss'Z'` (A.7). */
        public fun date(i: Instant): String = DATE.format(i)
    }
}
