package dev.cbomatic.outputs.csv

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** One CERT-In Table 9 group: its name, its CSV file and its field names in Table 9 order. */
@Serializable
public data class Table9GroupLayout(val group: String, val file: String, val fields: List<String>)

/** CERT-In Table 8 elements in document order. */
@Serializable
public data class Table8Layout(val caption: String, val elements: List<String>)

/** CERT-In Table 9 groups in document order. */
@Serializable
public data class Table9Layout(val caption: String, val groups: List<Table9GroupLayout>)

/** One SBI Appendix-T group row: `Sr.` label (`1.` … `4.`) and asset type. */
@Serializable
public data class AppendixTGroupLayout(val sr: String, val assetType: String)

/** CBOMatic's group 5 "Inventory information" (A.7). */
@Serializable
public data class InventoryGroupLayout(val comment: String = "", val sr: String, val label: String, val rows: List<String>)

/** SBI Appendix-T form (M0-13, A.7). */
@Serializable
public data class AppendixTLayout(
    val heading: String,
    val rfp: String,
    val columns: List<String>,
    val groups: List<AppendixTGroupLayout>,
    val inventoryGroup: InventoryGroupLayout,
)

/** The per-component self-declaration of one bank (the PSB sheet of the workbook). */
@Serializable
public data class PsbLayout(val comment: String = "", val source: String, val sheet: String, val fields: List<String>)

/**
 * The CSV layout data file `cbomatic/layout/csv-layout.json`, built from `spikes/results/M0-13-fields.yaml`.
 * Field names are never typed in code (§3.10); the `[CBOMatic]` columns are CBOMatic's own and live here (A.7).
 */
@Serializable
public data class CsvLayout(
    val comment: String = "",
    val certInTable8: Table8Layout,
    val certInTable9: Table9Layout,
    val sbiAppendixT: AppendixTLayout,
    val psbDeclaration: PsbLayout,
) {
    /** The Table 9 group named [name] (Algorithms, Keys, Protocols, Certificates). */
    public fun group(name: String): Table9GroupLayout = certInTable9.groups.first { it.group == name }

    public companion object {
        private const val RESOURCE = "/cbomatic/layout/csv-layout.json"
        private val json = Json { ignoreUnknownKeys = false }

        /** The bundled layout. */
        public val DEFAULT: CsvLayout by lazy {
            val text = requireNotNull(CsvLayout::class.java.getResourceAsStream(RESOURCE)) { "missing $RESOURCE" }
                .use { it.readBytes().toString(Charsets.UTF_8) }
            json.decodeFromString(serializer(), text)
        }

        public const val SOURCE: String = "[CBOMatic] Source"
        public const val COVERAGE: String = "[CBOMatic] Coverage"
        public const val KEY_KIND: String = "[CBOMatic] Key kind"
        public const val ELEMENT: String = "Element"
        public const val VALUE: String = "Value"

        /** `--submission-columns full` columns, in A.7 order. */
        public val FULL_COLUMNS: List<String> = listOf(
            "[CBOMatic] Status", "[CBOMatic] Quantum status", "[CBOMatic] Severity", "[CBOMatic] Vendor action",
            "[CBOMatic] Rule IDs", "[CBOMatic] Owner", "[CBOMatic] Usage", "[CBOMatic] Confidence",
            "[CBOMatic] Evidence", "[CBOMatic] bomRef",
        )

        /** `certin-product.csv` identity rows after `List` (A.7). */
        public val PRODUCT_IDENTITY_ROWS: List<String> = listOf(
            "[CBOMatic] Package name", "[CBOMatic] versionName", "[CBOMatic] versionCode", "[CBOMatic] Artefact SHA-256",
            "[CBOMatic] Scanned signer certificate SHA-256", "[CBOMatic] App-signing certificate SHA-256", "[CBOMatic] Artefact role",
        )

        /** Last column of the key and certificate tables (C12). */
        public const val FOUND_IN: String = "[CBOMatic] Found only in library or native files"

        /** `findings.csv` header (A.7). */
        public val FINDINGS_COLUMNS: List<String> = listOf(
            "bomRef", "Asset name", "Status", "Quantum status", "RSA today", "Severity", "Vendor action", "Rule ID", "CWE", "Owner", "Usage",
            "Confidence", "Coverage", "Evidence", "What to do",
        )

        /** The product-level List row label (§8.3; the List field of the Algorithms group). */
        public const val LIST: String = "List"
    }
}
