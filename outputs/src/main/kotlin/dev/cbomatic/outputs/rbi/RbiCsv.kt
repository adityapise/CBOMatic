package dev.cbomatic.outputs.rbi

import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.Asset
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateProps
import dev.cbomatic.api.Component
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.FieldPath
import dev.cbomatic.api.KeyKind
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.KeyTemplateProps
import dev.cbomatic.api.PinProps
import dev.cbomatic.api.ProtocolProps
import dev.cbomatic.api.Provenance
import dev.cbomatic.api.Purpose
import dev.cbomatic.api.QuantumStatus
import dev.cbomatic.api.RelationKind
import dev.cbomatic.api.SecretKeyProps
import dev.cbomatic.api.RsaToday
import dev.cbomatic.api.Status
import dev.cbomatic.api.Usage
import dev.cbomatic.outputs.report.RsaText
import dev.cbomatic.outputs.report.ScanCounts
import dev.cbomatic.outputs.csv.CsvDocument
import dev.cbomatic.outputs.csv.CsvLayout
import dev.cbomatic.outputs.csv.Disclaimer
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.csv.Table9Group
import dev.cbomatic.outputs.csv.Table9Rows
import dev.cbomatic.outputs.csv.Words
import dev.cbomatic.outputs.sanitise.Sanitiser
import java.io.OutputStream
import java.util.Locale

/**
 * `--format rbi`: a draft the vendor completes, on the layout of Annex III (inventory) and Annex V (questionnaire) of
 * the RBI Q-SAFE committee report. Every cell is a scan value, [VENDOR], [BANK] or [NOT_VISIBLE]: never blank, never
 * guessed. The report is a committee's recommendations, so the [notice] rows come first in both files.
 */
public object RbiCsv {
    public const val ANNEX_III: String = "rbi-annex-iii.csv"
    public const val ANNEX_V: String = "rbi-annex-v.csv"

    public const val VENDOR: String = "Vendor to confirm"
    public const val BANK: String = "Bank to complete"
    public const val NOT_VISIBLE: String = "Not visible in an app"

    private const val NOT_VISIBLE_LIBRARY = "Not visible in a library file"

    /** The app uses something here, or the scan found nothing, and the value could not be read. */
    public const val NOT_DETERMINED: String = "Not determined by the scan; vendor to confirm"

    /** The disclaimer's layout sentence of these files. */
    public const val LAYOUT: String = "Field layout is based on an RBI committee report; CBOMatic is not affiliated with " +
        "or endorsed by RBI, CERT-In, SBI or any bank."

    private const val NO_CBOM = "$VENDOR (no cbom.cdx.json was written in this run)"
    private const val UNRESOLVED = "runtime"
    private val UNRESOLVED_WORD = Regex("(?i)\\bruntime\\b")

    /** A component name with its file: `SQLCipher (libsqlcipher.so)`. */
    private val WITH_FILE = Regex("^(.*) \\(([^()]*\\.so)\\)$")

    public const val EVIDENCE: String = "[CBOMatic] Evidence from scan"
    public const val ANSWER_BY: String = "[CBOMatic] Answer by"
    public const val BOM_REF: String = "[CBOMatic] bomRef"

    private const val FIELD = "Field"
    private const val VALUE = "Value"
    private const val DECLARED = "(declared)"
    private const val NAMES_SHOWN = 20
    private const val BITS_PER_BYTE = 8

    /** Markers of the analyzers for "the scan could not tell": never printed as if they were values. */
    private val NO_VALUE = setOf("runtime", "unknown", "other")

    private val STATE = FieldPath("relatedCryptoMaterialProperties.state")
    private val ID = FieldPath("relatedCryptoMaterialProperties.id")
    private val CREATION = FieldPath("relatedCryptoMaterialProperties.creationDate")
    private val ACTIVATION = FieldPath("relatedCryptoMaterialProperties.activationDate")

    /** Writes Annex III: the metadata rows, an empty row, then one row per listed asset. */
    public fun writeAnnexIII(ctx: OutputContext, rows: Table9Rows, cbomSerial: String?, out: OutputStream) {
        val layout = RbiLayout.DEFAULT.annexIII
        val fields = layout.domains.flatMap { it.fields }
        val header = fields.map { it.name } + BOM_REF + CsvLayout.COVERAGE
        val metadata = metadata(ctx, cbomSerial)
        val above = listOf(listOf(FIELD, VALUE)) + layout.metadata.map { listOf(it.name, metadata.getValue(it.key)) } + listOf(emptyList())

        fun cells(values: Map<String, String>, bomRef: String): List<String> =
            fields.map { values.getValue(it.key) } + bomRef + rows.coverage

        val data = if (Table9Group.entries.sumOf { rows.count(it) } == 0) {
            sequenceOf(cells(noAsset(ctx), "No asset"))
        } else {
            Table9Group.entries.asSequence().flatMap { g -> rows.sequence(g) }.map { cells(asset(ctx, rows, it.asset, it.name), it.asset.bomRef) }
        }
        // F02m: Annex III has no count sentence, so the shipped private keys are said in a row of its own.
        val keys = listOfNotNull(RsaText.shippedSentence(ctx.inventory.assets)?.let { listOf("# $it") })
        CsvDocument.write(ctx, header, data, out, notice(ctx, "Annex III") + keys, above, LAYOUT, footnotes = false)
    }

    /** Writes Annex V: one row per question, numbered as RBI numbers them. */
    public fun writeAnnexV(ctx: OutputContext, rows: Table9Rows, out: OutputStream) {
        val layout = RbiLayout.DEFAULT.annexV
        val header = layout.columns + EVIDENCE + ANSWER_BY
        val evidence = evidence(ctx, rows)
        val data = layout.areas.asSequence().flatMap { it.questions }
            .map { listOf(it.number.toString(), it.area, it.question, evidence[it.number] ?: notVisible(ctx), VENDOR) }
        CsvDocument.write(ctx, header, data, out, notice(ctx, "Annex V"), layout = LAYOUT, footnotes = false)
    }

    /** The first rows of both files: what this is, what to do before sending it and how quantum status is rated. */
    private fun notice(ctx: OutputContext, annex: String): List<List<String>> {
        val source = RbiLayout.DEFAULT.source
        return listOf(
            "# Draft for the vendor to complete. Layout based on $annex of the RBI committee report \"${source.title}\" " +
                "(recommendations): ${source.url}. Not an RBI form, and without RBI approval.",
            "# Before you send it: replace every \"$VENDOR\" and \"Not determined by the scan\" with your own answer. " +
                "Leave \"$BANK\" to the bank. \"${notVisible(ctx)}\" means that no ${ctx.words.noun} file can show it.",
            "# Quantum status follows CBOMatic's rules. The report's value \"quantum-weakened\" is not used: AES is listed " +
                "as quantum-resistant for every key size, also when the size was not seen.",
        ).map { listOf(it) }
    }

    // ---- Annex III ---------------------------------------------------------------------------------------------

    private fun metadata(ctx: OutputContext, cbomSerial: String?): Map<String, String> {
        val inv = ctx.inventory
        val s = inv.subject
        val version = listOfNotNull(s.versionName?.let { t(it) }, s.versionCode?.let { "($it)" }).joinToString(" ")
        val words = ctx.words
        val scope = "This ${words.noun} file only: ${t(s.fileName)} (SHA-256 ${t(s.sha256)})" +
            (s.appId?.let { ", ${t(it)}" } ?: "") + (if (version.isEmpty()) "" else " $version") +
            ". Servers, back-end systems and other applications are not covered. Coverage: ${coverage(ctx)}." +
            (if (s.sdkSubject != null) " ${CoverageNotes.SDK_IN_HOST}" else "") +
            (if (words.library) " ${CoverageNotes.LIBRARY_NOT_CHECKED}" else "") +
            (if (inv.runInfo.scanComplete) "" else " Partial scan: some units did not finish.")
        val date = ctx.runDate?.takeUnless { ctx.reproducible }?.toString()
            ?: "${Disclaimer.REPRODUCIBLE_DATE}; evaluated as of ${inv.runInfo.asOf}"
        return mapOf(
            "cbomReferenceId" to (cbomSerial ?: NO_CBOM),
            "nameOfEntity" to BANK,
            "inventoryScope" to scope,
            "discoveryMethod" to "Automated scan (static analysis of the ${words.noun} file)",
            "dateOfGenerationLastUpdate" to date,
            "reviewFrequency" to VENDOR,
            "accountableOwner" to BANK,
        )
    }

    /** The cells that are the same for the whole file; the asset rows replace the others. */
    private fun base(ctx: OutputContext): Map<String, String> {
        val s = ctx.inventory.subject
        val sdk = s.sdkSubject
        val name = ctx.product.name?.takeIf { it.isNotBlank() }?.let { "${t(it)} $DECLARED" }
            ?: sdk?.name?.takeIf { it.isNotBlank() }?.let { "${t(it)} $DECLARED" }
            ?: s.library?.let { t(it.name) }
            ?: ctx.appLabel?.takeIf { it.isNotBlank() }?.let { t(it) }
            ?: s.appId?.takeIf { it.isNotBlank() }?.let { t(it) }
            ?: VENDOR
        val supplier = ctx.product.supplier?.takeIf { it.isNotBlank() }?.let { "${t(it)} $DECLARED" } ?: VENDOR
        return mapOf(
            "assetId" to BANK,
            "systemApplicationName" to name,
            "assetTypeLayer" to if (ctx.words.library) "Library" else "Application",
            "businessCriticality" to BANK,
            "dataClassificationAndShelfLife" to BANK,
            "hostingAndExposure" to VENDOR,
            "systemOwnerVendor" to supplier,
            "certificationStatus" to "${notVisible(ctx)}; vendor to confirm",
            "cipherSuite" to notVisible(ctx),
            "cryptographicDependencies" to VENDOR,
            "hndlRiskAssessment" to BANK,
            "cryptoAgility" to VENDOR,
            "migrationConstraints" to VENDOR,
            "migrationPriority" to BANK,
            "proposedTransitionStrategy" to VENDOR,
            "targetCryptographicStandard" to VENDOR,
            "estimatedMigrationEffort" to VENDOR,
            "targetMigrationDate" to VENDOR,
            "migrationStatus" to VENDOR,
            "verificationReviewDate" to VENDOR,
        )
    }

    /** The one row of a scan with no listed asset: it says what was not found, and how much was looked at. */
    private fun noAsset(ctx: OutputContext): Map<String, String> {
        val none = "No cryptographic asset found ${analysed(ctx)}"
        return base(ctx) + listOf(
            "cryptographicAssetType", "cryptographicPrimitive", "keySizeSecurityParameters", "modeAndPadding",
            "cryptographicLibraryModule", "usageContext", "protocolAndVersion", "certificateDetails", "keyManagementAndRotation",
        ).associateWith { NOT_DETERMINED } + mapOf(
            "algorithmAndVariant" to none,
            "quantumVulnerabilityStatus" to "Yet to be assessed",
            "pqcHybridCompatibility" to "No PQC seen ${analysed(ctx)}",
        )
    }

    private fun asset(ctx: OutputContext, rows: Table9Rows, a: Asset, name: String): Map<String, String> {
        val p = a.props
        val algorithms = if (p is AlgorithmProps) listOf(a) else rows.related(a, RelationKind.ALGORITHM)
        val type = when (p) {
            is AlgorithmProps -> "Algorithm"
            is CertificateProps -> "Certificate: $name"
            is ProtocolProps -> "Protocol: $name"
            is KeyProps, is SecretKeyProps, is KeyTemplateProps, is PinProps -> "Key: ${named(a, name)}"
        }
        val primitive = algorithms.mapNotNull { (it.props as? AlgorithmProps)?.primitive }
            .filter { it !in NO_VALUE }.map { t(it) }.distinct().joinToString("; ")
        return base(ctx) + mapOf(
            "cryptographicAssetType" to type,
            "cryptographicPrimitive" to primitive.ifEmpty { VENDOR },
            "algorithmAndVariant" to algorithmName(rows, a, name),
            "keySizeSecurityParameters" to size(ctx, rows, a),
            "modeAndPadding" to modeAndPadding(ctx, a),
            "cryptographicLibraryModule" to library(ctx, a),
            "usageContext" to usage(ctx, rows, a),
            "protocolAndVersion" to (if (p is ProtocolProps) protocol(ctx, name, p) else VENDOR),
            "cipherSuite" to cipherSuites(ctx, p as? ProtocolProps),
            "certificateDetails" to certificate(ctx, rows, a),
            "keyManagementAndRotation" to keyManagement(ctx, rows, a),
            "quantumVulnerabilityStatus" to quantum(a.quantumStatus),
            "pqcHybridCompatibility" to when (a.quantumStatus) {
                QuantumStatus.PQC -> pqcSeen(ctx, a, "PQC")
                QuantumStatus.HYBRID -> pqcSeen(ctx, a, "Hybrid")
                else -> "No PQC seen for this asset ${analysed(ctx)}"
            },
        )
    }

    private fun pqcSeen(ctx: OutputContext, a: Asset, what: String): String = if (usedByApp(ctx, a)) {
        "$what seen in the ${ctx.words.noun}'s own ${ownPlaces(ctx)}; compatibility to be confirmed by the vendor"
    } else {
        "Contained in bundled or unattributed code; use by the ${ctx.words.noun} was not seen ${analysed(ctx)}. $VENDOR"
    }

    /** Where a use of the file's own can be seen: a library has no signature that is checked. */
    private fun ownPlaces(ctx: OutputContext): String = if (ctx.words.library) "code or configuration" else "code, configuration or signature"

    private fun notVisible(ctx: OutputContext): String = if (ctx.words.library) NOT_VISIBLE_LIBRARY else NOT_VISIBLE

    /** `(platform default)`; a library's default is not one value. */
    private fun defaulted(ctx: OutputContext): String =
        if (ctx.words.library) " (platform default: ${Words.PLATFORM_DEPENDS})" else " (platform default)"

    /** True when the app (or the SDK under analysis) itself calls or configures [a]; all else is only contained. */
    private fun usedByApp(ctx: OutputContext, a: Asset): Boolean {
        val own = ctx.inventory.components.filter { it.kind == ComponentKind.APP || it.kind == ComponentKind.SDK_UNDER_ANALYSIS }
            .map { it.ref }.toSet()
        return a.occurrences.any { it.usage != Usage.CAPABILITY && it.componentRef in own }
    }

    private fun algorithmName(rows: Table9Rows, a: Asset, name: String): String {
        val names = when (val p = a.props) {
            is AlgorithmProps -> listOf(name)
            is SecretKeyProps -> listOf(t(p.algorithm))
            is CertificateProps -> rows.related(a, RelationKind.SIGNATURE_ALG).map { t(it.name) }
            else -> rows.related(a, RelationKind.ALGORITHM).map { t(it.name) }
        }
        return names.filter { it.isNotBlank() }
            .map { if (it.equals(UNRESOLVED, ignoreCase = true)) NOT_DETERMINED else marked(it) }
            .distinct().joinToString("; ").ifEmpty { VENDOR }
    }

    private fun size(ctx: OutputContext, rows: Table9Rows, a: Asset): String = when (val p = a.props) {
        is AlgorithmProps -> listOfNotNull(
            p.keySize?.let { "$it bits" + if (p.keySizeSource == "default") defaulted(ctx) else "" },
            p.curve?.takeIf { it !in NO_VALUE }?.let { "curve ${t(it)}" },
            p.paramSet?.takeIf { it !in NO_VALUE }?.let { "parameter set ${t(it)}" },
        ).joinToString("; ").ifEmpty { VENDOR }
        is KeyProps -> keySize(p)
        is SecretKeyProps -> "${p.secret.length * BITS_PER_BYTE} bits"
        is KeyTemplateProps -> p.size?.let { "$it bits" + if (p.sizeSource == "default") defaulted(ctx) else "" } ?: VENDOR
        is CertificateProps -> rows.related(a, RelationKind.PUBLIC_KEY).mapNotNull { it.props as? KeyProps }
            .map { "public key ${keySize(it)}" }.distinct().joinToString("; ").ifEmpty { VENDOR }
        is PinProps, is ProtocolProps -> VENDOR
    }

    private fun keySize(p: KeyProps): String =
        listOfNotNull(p.size?.let { "$it bits" }, p.curve?.takeIf { it !in NO_VALUE }?.let { "curve ${t(it)}" }).joinToString("; ").ifEmpty { VENDOR }

    private fun modeAndPadding(ctx: OutputContext, a: Asset): String {
        val parts = when (val p = a.props) {
            is AlgorithmProps -> listOfNotNull(
                p.mode?.takeIf { it !in NO_VALUE }?.let { "mode ${t(it).uppercase(Locale.ROOT)}" + if (AlgFlag.DEFAULTED_MODE in p.flags) defaulted(ctx) else "" },
                p.padding?.takeIf { it !in NO_VALUE }?.let { "padding ${t(it)}" }
                    ?: "padding set by the provider default".takeIf { AlgFlag.PROVIDER_DEFAULT_PADDING in p.flags },
            )
            is KeyTemplateProps -> listOfNotNull(resolved("mode", p.blockModes), resolved("padding", p.paddings))
            else -> emptyList()
        }
        val unresolved = when (val p = a.props) {
            is AlgorithmProps -> p.mode in NO_VALUE || p.padding in NO_VALUE
            is KeyTemplateProps -> (p.blockModes + p.paddings).any { it in NO_VALUE }
            else -> false
        }
        return (parts + listOfNotNull(NOT_DETERMINED.takeIf { unresolved })).joinToString("; ").ifEmpty { VENDOR }
    }

    /** `label a, b` of the values the scan could read; null if it read none. */
    private fun resolved(label: String, values: List<String>): String? =
        values.filter { it !in NO_VALUE }.takeIf { it.isNotEmpty() }?.let { "$label ${list(it)}" }

    /** The provider, TLS stack and library components where the asset was seen; the app's own code says nothing. */
    private fun library(ctx: OutputContext, a: Asset): String {
        val byRef = ctx.inventory.components.associateBy { it.ref }
        val seen = libraries(
            a.occurrences.mapNotNull { byRef[it.componentRef] }.filter { it.kind == ComponentKind.LIBRARY || it.kind == ComponentKind.NATIVE_LIB },
            noVersion = " (version not determined)",
        )
        val parts = listOfNotNull(
            (a.props as? AlgorithmProps)?.provider?.takeIf { it !in NO_VALUE }?.let { "provider ${t(it)}" },
            (a.props as? ProtocolProps)?.stack?.takeIf { it !in NO_VALUE }?.let { "TLS stack ${t(it)}" },
            seen.takeIf { it.isNotEmpty() }?.let { "seen in ${shown(it)}" },
        )
        return parts.joinToString("; ").ifEmpty { VENDOR }
    }

    /** Only what the scan shows: no guess such as "data at rest". */
    private fun usage(ctx: OutputContext, rows: Table9Rows, a: Asset): String {
        val uses = when (val p = a.props) {
            is AlgorithmProps -> listOfNotNull(
                "code signing".takeIf { AlgFlag.APK_SIGNING in p.flags },
                "digital signature".takeIf { p.primitive == "signature" || p.purpose == Purpose.SIGNATURE },
                "key wrapping".takeIf { p.primitive == "key-wrap" },
                "key derivation".takeIf { p.purpose == Purpose.KEY_DERIVATION },
                "integrity".takeIf { p.purpose == Purpose.INTEGRITY },
                "cache key".takeIf { p.purpose == Purpose.CACHE_KEY },
            )
            is CertificateProps -> listOfNotNull(
                "code signing".takeIf { CertRole.APK_SIGNER in p.roles || CertRole.UPLOAD_KEY in p.roles },
                "authentication (trusted or pinned certificate)".takeIf { CertRole.TRUST_ANCHOR in p.roles || CertRole.PINNED in p.roles },
            )
            is KeyProps -> listOfNotNull(
                "code signing".takeIf { p.keyKind == KeyKind.SIGNING_KEY || p.keyKind == KeyKind.UPLOAD_KEY },
                "authentication (certificate pinning)".takeIf { p.keyKind == KeyKind.PINNED_KEY_HASH },
            )
            is PinProps -> listOf("authentication (certificate pinning)")
            is ProtocolProps -> listOf("data-in-transit")
            is KeyTemplateProps -> listOfNotNull(
                resolved("key purposes set in code:", p.purposes),
                NOT_DETERMINED.takeIf { p.purposes.any { it in NO_VALUE } },
            )
            is SecretKeyProps -> emptyList()
        }
        // C12: where bundled material sits, next to what its role says.
        val bundled = if (a.storedOnlyInLibraryOrNativeFiles) {
            listOf("${Table9Rows.ONLY_BUNDLED} (${rows.owners(a).joinToString("; ")}): the scan does not show whether the ${ctx.words.noun} uses it")
        } else {
            emptyList()
        }
        return (uses.distinct() + bundled).joinToString("; ").ifEmpty { VENDOR }
    }

    private fun protocol(ctx: OutputContext, name: String, p: ProtocolProps): String {
        val noun = ctx.words.noun
        val versions = p.versions?.takeIf { it.isNotEmpty() }
        val known = versions.orEmpty().filter { it !in NO_VALUE }
        return when {
            known.size < versions.orEmpty().size && known.isEmpty() -> "$name: $NOT_DETERMINED"
            known.size < versions.orEmpty().size -> "$name ${list(known)} (configured in the $noun); others: $NOT_DETERMINED"
            versions != null -> "$name ${list(versions)} (configured in the $noun)"
            ctx.words.library -> "$name, platform default: ${Words.PLATFORM_DEPENDS}; no version set by the library seen"
            p.platformRange != null -> "$name, platform default (${t(p.platformRange.orEmpty())}); no version set by the app seen"
            else -> "$name, platform default; no version set by the app seen"
        }
    }

    private fun cipherSuites(ctx: OutputContext, p: ProtocolProps?): String {
        val suites = p?.cipherSuites.orEmpty()
        val known = suites.filter { it !in NO_VALUE }
        val configured = listOfNotNull(
            known.takeIf { it.isNotEmpty() }?.let { "Configured: ${list(it)}" },
            NOT_DETERMINED.takeIf { known.size < suites.size },
        )
        return if (configured.isEmpty()) notVisible(ctx) else "${configured.joinToString("; ")}. Negotiated suite: ${notVisible(ctx)}"
    }

    private fun certificate(ctx: OutputContext, rows: Table9Rows, a: Asset): String = when (val p = a.props) {
        is CertificateProps -> listOfNotNull(
            "SHA-256 ${t(p.sha256)}",
            p.subject?.let { "subject ${t(it)}" },
            p.issuer?.let { "issuer ${t(it)}" },
            p.notBefore?.let { "valid from ${Table9Rows.date(it)}" },
            p.notAfter?.let { "valid to ${Table9Rows.date(it)}" },
            rows.related(a, RelationKind.SIGNATURE_ALG).takeIf { it.isNotEmpty() }?.let { algs -> "signature algorithm ${algs.joinToString(", ") { t(it.name) }}" },
            "pinned by key hash; certificate not in the ${ctx.words.noun}, details from the CBOMatic pin database".takeIf { p.fromPinDbOnly },
        ).joinToString("; ")
        is PinProps -> "Pinned public key hash" + (if (p.hosts.isEmpty()) "" else " for ${list(p.hosts)}") + "; certificate ${notVisible(ctx)}"
        else -> VENDOR
    }

    private fun keyManagement(ctx: OutputContext, rows: Table9Rows, a: Asset): String {
        val storage = when (val p = a.props) {
            is KeyTemplateProps -> Table9Rows.keyKindText(KeyKind.DEVICE_GENERATED_TEMPLATE)
            is SecretKeyProps -> "${Table9Rows.keyKindText(KeyKind.HARDCODED_SECRET)} in the ${ctx.words.noun}"
            is KeyProps -> Table9Rows.keyKindText(p.keyKind)
            else -> null
        }
        fun declared(field: FieldPath, label: String): String? =
            a.declared[field]?.takeIf { a.provenance[field] != Provenance.CONFLICT }?.let { "$label ${t(it)} $DECLARED" }
        // F02m: the shipped private key itself, and the algorithm row of its size.
        val shipped = rows.keyWarnings[a.bomRef] ?: RsaText.sizeNote(a, rows.shippedRsaSizes)
        val parts = listOfNotNull(
            shipped,
            storage,
            declared(ID, "key ID"),
            declared(STATE, "state"),
            declared(CREATION, "created"),
            declared(ACTIVATION, "activated"),
        )
        return if (parts.isEmpty()) VENDOR else "${parts.joinToString("; ")}; rotation: $VENDOR"
    }

    private fun quantum(q: QuantumStatus): String = when (q) {
        QuantumStatus.QUANTUM_VULNERABLE -> "Quantum-vulnerable"
        QuantumStatus.QUANTUM_RESISTANT -> "Quantum-resistant"
        QuantumStatus.UNKNOWN -> "Yet to be assessed"
        QuantumStatus.HYBRID, QuantumStatus.PQC -> q.name
    }

    // ---- Annex V -----------------------------------------------------------------------------------------------

    /** Evidence for questions 1-5 and 16 by question number; every other question gets [NOT_VISIBLE]. */
    private fun evidence(ctx: OutputContext, rows: Table9Rows): Map<Int, String> {
        val inv = ctx.inventory
        val listed = Table9Group.entries.flatMap { rows.rows(it) }
        val libraries = libraries(
            inv.components.filter { it.kind == ComponentKind.LIBRARY || it.kind == ComponentKind.NATIVE_LIB || it.kind == ComponentKind.PROTECTOR },
            noVersion = "",
        )
        val found = if (libraries.isEmpty()) "No libraries found ${analysed(ctx)}." else "Libraries found ${analysed(ctx)}: ${shown(libraries)}."
        val quantum = if (listed.isEmpty()) {
            "No cryptographic asset found ${analysed(ctx)}."
        } else {
            val counts = QuantumStatus.entries.joinToString("; ") { q ->
                val of = listed.filter { it.asset.quantumStatus == q }
                val contained = if (q == QuantumStatus.PQC || q == QuantumStatus.HYBRID) of.count { !usedByApp(ctx, it.asset) } else 0
                "${quantum(q)}: ${of.size}" + if (contained > 0) " ($contained only in bundled or unattributed code)" else ""
            }
            "Listed assets found ${analysed(ctx)}: $counts."
        }
        // F02k: a signer that only a rule about the file rates weak looks like a weak algorithm; say why.
        val weakNames = listed.filter { it.asset.status == Status.WEAK_NOW }
            .map { named(it.asset, it.name) + if (weakForTheFile(it.asset)) " (because of the APK file, not the algorithm)" else "" }.distinct().sorted()
        val rated = "rated weak by CBOMatic's rules (WEAK_NOW)"
        val weak = if (weakNames.isEmpty()) {
            "No asset $rated ${analysed(ctx)}."
        } else {
            "${rated.replaceFirstChar { it.uppercase(Locale.ROOT) }} ${analysed(ctx)}: ${shown(weakNames)}."
        }
        // F02a: "not weak" alone would read as "fine" while a key size or a raw RSA call is still open.
        val openNames = RsaText.openNames(listed.map { it.asset }).map(::marked)
        val open = if (openNames.isEmpty()) "" else " To check, not proven weak: ${shown(openNames)}."
        val rsa = RsaText.sentence(ScanCounts(ctx.inventory))?.let { " $it" }.orEmpty()
        val pqc = pqc(ctx)
        return mapOf(
            1 to "Inventory made by this scan of the ${ctx.words.noun} file, not the vendor's own inventory: " +
                Table9Group.entries.joinToString("; ") { rows.countText(it) } +
                " (see $ANNEX_III). Coverage: ${coverage(ctx)}.",
            2 to "$found Components that were not identified are not listed.",
            3 to "$quantum The vendor's own assessment is ${notVisible(ctx).lowercase(Locale.ROOT)}.",
            4 to "$weak$open$rsa $pqc Alignment with standards is not assessed by the scan.",
            5 to "$pqc Development work and plans are ${notVisible(ctx).lowercase(Locale.ROOT)}.",
            16 to "Library list only. $found The scan does not assess their quantum readiness.",
        )
    }

    /**
     * A file rule hits [a], and no other rule that could rate it weak. Our QV and CHECK rules never do; one of a custom pack can, which
     * [Asset.rsaToday] shows for RSA. For other algorithms that case is not seen here.
     */
    private fun weakForTheFile(a: Asset): Boolean = a.rsaToday != RsaToday.WEAK_TODAY && a.rsaToday != RsaToday.WEAK_ONLY_STORED &&
        a.ruleHits.any { it.ruleId in RsaToday.FILE_RULES } &&
        a.ruleHits.all { it.ruleId in RsaToday.FILE_RULES || it.ruleId.startsWith("QV-") || it.ruleId.startsWith(RsaToday.CHECK_RULE_PREFIX) }

    /** PQC and hybrid names the app uses; those that are only contained in other code are named apart. */
    private fun pqc(ctx: OutputContext): String {
        val (used, contained) = ctx.inventory.assets
            .filter { it.quantumStatus == QuantumStatus.PQC || it.quantumStatus == QuantumStatus.HYBRID }
            .partition { usedByApp(ctx, it) }
        fun names(assets: List<Asset>) = shown(assets.map { named(it, t(it.name)) }.distinct().sorted())
        val seen = if (used.isEmpty()) {
            "No use of PQC by the ${ctx.words.noun} seen ${analysed(ctx)}."
        } else {
            "PQC or hybrid seen in the ${ctx.words.noun}'s own ${ownPlaces(ctx)} ${analysed(ctx)}: ${names(used)}."
        }
        if (contained.isEmpty()) return seen
        return "$seen Contained in bundled or unattributed code, use by the ${ctx.words.noun} not seen: ${names(contained)}."
    }

    // ---- helpers -----------------------------------------------------------------------------------------------

    private fun coverage(ctx: OutputContext): String =
        "${ctx.inventory.coverage.level}, ${Disclaimer.share(ctx.inventory)}% of code bytes analysed"

    /** "in the analysed part (coverage: …)": how every "not found" is worded. */
    private fun analysed(ctx: OutputContext): String = "in the analysed part (coverage: ${coverage(ctx)})"

    private fun t(v: String): String = Sanitiser.cap(v)

    /** The analyzers' marker word only stands in algorithm and secret names; other names are real and stay. */
    private fun marked(algorithm: String): String = UNRESOLVED_WORD.replace(algorithm, "(algorithm not determined)")

    private fun named(a: Asset, name: String): String =
        if (a.props is AlgorithmProps || a.props is SecretKeyProps) marked(name) else name

    /** Each library once, with its versions and the `.so` files that carry it; such a file is not listed again. */
    private fun libraries(components: List<Component>, noVersion: String): List<String> {
        val carried = components.mapNotNull { WITH_FILE.find(it.name)?.groupValues?.get(2) }.toSet()
        val named = components.filterNot { it.name in carried && it.version == null }
        return named.groupBy { WITH_FILE.find(it.name)?.groupValues?.get(1) ?: it.name }.map { (name, same) ->
            val versions = same.mapNotNull { it.version }.filter { it !in NO_VALUE }.distinct().sorted()
            val files = same.mapNotNull { WITH_FILE.find(it.name)?.groupValues?.get(2) }.distinct().sorted()
            t(name) + (if (versions.isEmpty()) noVersion else " ${list(versions)}") +
                (if (files.isEmpty()) "" else " (${list(files)})")
        }.sorted()
    }

    private fun list(values: List<String>): String = shown(values.map { t(it) })

    private fun shown(values: List<String>): String {
        val more = values.size - NAMES_SHOWN
        return values.take(NAMES_SHOWN).joinToString(", ") + if (more > 0) " (+$more more)" else ""
    }
}
