package dev.cbomatic.outputs.csv

import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.LibrarySubject
import dev.cbomatic.api.ProtocolProps
import dev.cbomatic.api.StatusPolicy
import dev.cbomatic.outputs.Utf8Out
import dev.cbomatic.outputs.sanitise.Sanitiser
import java.io.OutputStream
import java.util.Locale

/** `certin-product.csv` (§8.5, A.7): Table 8 elements, List, then the product identity rows. */
public object ProductCsv {
    public const val FILE_NAME: String = "certin-product.csv"

    private const val OBSERVED = "observed"
    private const val DECLARED = "declared"
    private const val HARDWARE = "Not applicable: software artefact (no quantum hardware)"
    private const val ENVIRONMENT = "Not applicable: software artefact"
    private const val VULNERABILITIES = "Not assessed by CBOMatic (see vendor SBOM/VEX)"
    private const val ATTESTATIONS = "See signed cover letter"
    private const val NO_DEPENDENCIES = "No libraries found in analysed code"
    private const val NONE = "none"

    /** Index of `Version` in a Protocols row (Name, Asset Type, Version, …). */
    private const val PROTOCOL_VERSION_CELL = 2
    private val DEPENDENCY_KINDS = setOf(ComponentKind.LIBRARY, ComponentKind.NATIVE_LIB, ComponentKind.PROTECTOR)

    private const val NOT_FOR_LIBRARY = "n/a (library)"
    private const val VENDOR_DECLARE = "Vendor to declare"
    private const val NOT_BUNDLED = "libraries it needs but does not contain were not checked"

    /** One product row: value and source (`observed`, `declared`, or empty for fixed and fallback texts). */
    private data class Cell(val value: String, val source: String)

    /** Header and data rows before CSV escaping. */
    public fun table(ctx: OutputContext, rows: Table9Rows = Table9Rows(ctx)): Pair<List<String>, List<List<String>>> {
        val header = listOf(CsvLayout.ELEMENT, CsvLayout.VALUE, CsvLayout.SOURCE, CsvLayout.COVERAGE)
        val elements = ctx.layout.certInTable8.elements
        val values = table8(ctx, rows)
        require(values.size == elements.size) { "Table 8 has ${elements.size} elements" }
        val labels = elements + CsvLayout.LIST + CsvLayout.PRODUCT_IDENTITY_ROWS
        val cells = values + list(rows) + identity(ctx)
        val data = labels.zip(cells) { label, c -> listOf(label, c.value, c.source, rows.coverage) }
        return header to data
    }

    /** Writes the file to [out]. */
    public fun write(ctx: OutputContext, rows: Table9Rows, out: OutputStream) {
        val (header, data) = table(ctx, rows)
        CsvDocument.write(ctx, header, data.asSequence(), out)
    }

    /** The encoded file. */
    public fun write(ctx: OutputContext, rows: Table9Rows = Table9Rows(ctx)): ByteArray = Utf8Out.bytes { write(ctx, rows, it) }

    /** §8.3 List: distinct algorithm names (CALLED/CONFIG), sorted, each with status and, when different, quantum status. */
    public fun listText(rows: Table9Rows): String {
        val algs = rows.rows(Table9Group.ALGORITHMS)
        if (algs.isEmpty()) return rows.emptyText(Table9Group.ALGORITHMS)
        return algs.groupBy { it.name }.entries
            .sortedWith(compareBy<Map.Entry<String, List<Table9Row>>> { it.key.lowercase(Locale.ROOT) }.thenBy { it.key })
            .joinToString(", ") { (name, list) ->
                val status = StatusPolicy.mostUrgent(list.map { it.asset.status })
                val quantum = StatusPolicy.mostUrgentQuantum(list.map { it.asset.quantumStatus })
                val label = if (quantum == null || quantum.name == status?.name) "${status?.name}" else "${status?.name}; ${quantum.name}"
                "$name ($label)"
            }
    }

    /** `Algorithms: 12; Keys: 3; Protocols: 2; Certificates: 4 (see certin-*.csv)`. */
    public fun assetCounts(rows: Table9Rows): String =
        Table9Group.entries.joinToString("; ") { rows.countText(it) } + " (see certin-*.csv)"

    private fun table8(ctx: OutputContext, rows: Table9Rows): List<Cell> {
        val inv = ctx.inventory
        val s = inv.subject
        val library = s.library
        val fallback = ctx.fallback
        val sdk = s.sdkSubject
        val d = ctx.product
        val modelName = declared(d.name) ?: declared(sdk?.name)
            ?: library?.let { Cell(Sanitiser.cap(it.name), from(it.nameSource)) }
            ?: observed(ctx.appLabel) ?: observed(s.appId) ?: Cell(fallback.DECLARE, "")
        val version = declared(d.version) ?: declared(sdk?.version)
            ?: library?.let { libraryVersion(it) }
            ?: observed(versionText(s.versionName, s.versionCode)) ?: Cell(fallback.DECLARE, "")
        val vendor = listOfNotNull(d.supplier?.let { Sanitiser.cap(it) }, d.origin?.let { "origin: ${Sanitiser.cap(it)}" })
            .joinToString("; ").ifEmpty { null }?.let { Cell(it, DECLARED) } ?: Cell(fallback.DECLARE, "")
        val license = declared(d.license) ?: Cell(fallback.DECLARE, "")
        val protocols = rows.rows(Table9Group.PROTOCOLS).map { r ->
            val p = r.asset.props as ProtocolProps
            "${r.name} (${Sanitiser.cap(p.stack)}): ${r.table9[PROTOCOL_VERSION_CELL]}"
        }.joinToString("; ").ifEmpty { rows.emptyText(Table9Group.PROTOCOLS) }
        val deps = inv.components.filter { it.kind in DEPENDENCY_KINDS }
            .map { c -> Sanitiser.cap(c.name) + (c.version?.let { " ${Sanitiser.cap(it)}" } ?: "") }
            .distinct().sortedWith(compareBy<String> { it.lowercase(Locale.ROOT) }.thenBy { it })
            .joinToString("; ").ifEmpty { NO_DEPENDENCIES }
            .let { if (library == null) it else "$it; $NOT_BUNDLED" }
        return listOf(
            modelName,
            version,
            vendor,
            license,
            Cell(assetCounts(rows), OBSERVED),
            Cell(protocols, OBSERVED),
            Cell(HARDWARE, ""),
            Cell(deps, OBSERVED),
            Cell(ENVIRONMENT, ""),
            Cell(VULNERABILITIES, ""),
            // An app is handed over with a signed cover letter; nothing says so for a library.
            Cell(if (library == null) ATTESTATIONS else VENDOR_DECLARE, ""),
        )
    }

    private fun list(rows: Table9Rows): List<Cell> = listOf(Cell(listText(rows), OBSERVED))

    /** The version with where it came from; a version text found in the code is offered, never claimed. */
    private fun libraryVersion(l: LibrarySubject): Cell = l.version?.let { Cell(Sanitiser.cap(it), from(l.versionSource)) } ?: noVersion(l)

    /** The identity row: what the file states, never a declared version. */
    private fun fileVersion(l: LibrarySubject): Cell = l.fileVersion?.let { Cell(Sanitiser.cap(it), from(l.fileVersionSource.orEmpty())) } ?: noVersion(l)

    private fun noVersion(l: LibrarySubject): Cell =
        Cell(VENDOR_DECLARE + (l.codeVersion?.let { " (version text in the code: ${Sanitiser.cap(it)})" } ?: ""), "")

    private fun from(source: String): String = if (source.startsWith("--") || source == "supplement") DECLARED else "$OBSERVED ($source)"

    private fun identity(ctx: OutputContext): List<Cell> {
        val s = ctx.inventory.subject
        val prov = s.provenance
        val fallback = ctx.fallback
        s.library?.let { l ->
            // No version code or signer: they belong to the app that uses the library. An AAR's manifest has a package name.
            val none = Cell(NOT_FOR_LIBRARY, "")
            return listOf(
                observed(l.manifestPackage) ?: none,
                fileVersion(l),
                none,
                Cell(Sanitiser.cap(s.sha256), OBSERVED),
                none,
                none,
                Cell(Sanitiser.cap(prov.artefactRole), OBSERVED),
            )
        }
        val signers = prov.signerCerts.map { it.sha256 }.distinct().sorted().joinToString("; ") { Sanitiser.cap(it) }
        return listOf(
            observed(s.appId) ?: Cell(fallback.DECLARE, ""),
            observed(s.versionName) ?: Cell(fallback.DECLARE, ""),
            observed(s.versionCode?.toString()) ?: Cell(fallback.DECLARE, ""),
            Cell(Sanitiser.cap(s.sha256), OBSERVED),
            Cell(signers.ifEmpty { NONE }, OBSERVED),
            // Only the flag or the supplement can set it (§5.4), so it is never observed.
            declared(prov.appSigningCertSha256) ?: declared(ctx.product.appSigningCertSha256) ?: Cell(fallback.DECLARE, ""),
            Cell(Sanitiser.cap(prov.artefactRole), OBSERVED),
        )
    }

    private fun versionText(name: String?, code: Long?): String? = when {
        name != null && code != null -> "$name ($code)"
        name != null -> name
        code != null -> "($code)"
        else -> null
    }

    private fun observed(v: String?): Cell? = v?.takeIf { it.isNotBlank() }?.let { Cell(Sanitiser.cap(it), OBSERVED) }

    private fun declared(v: String?): Cell? = v?.takeIf { it.isNotBlank() }?.let { Cell(Sanitiser.cap(it), DECLARED) }
}
