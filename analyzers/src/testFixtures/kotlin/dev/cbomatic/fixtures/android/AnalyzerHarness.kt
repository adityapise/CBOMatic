package dev.cbomatic.fixtures.android

import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.AnalysisOptions
import dev.cbomatic.api.Analyzer
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.BudgetExceeded
import dev.cbomatic.api.BudgetKind
import dev.cbomatic.api.Budgets
import dev.cbomatic.api.DiagnosticLog
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.FactKey
import dev.cbomatic.api.Knowledge
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.Limits
import dev.cbomatic.api.ObjectLimits
import dev.cbomatic.api.Thresholds
import dev.cbomatic.engine.config.EngineDefaults
import dev.cbomatic.api.PackRef
import dev.cbomatic.api.ToolInfo
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.time.LocalDate
import java.util.zip.ZipInputStream

/** In-memory [ArtifactView] for analyzer tests: container → path → bytes, plus raw container bytes (no engine needed). */
class MapArtifactView(
    override val kind: InputKind,
    private val files: Map<String, Map<String, ByteArray>>,
    private val raw: Map<String, ByteArray> = emptyMap(),
) : ArtifactView {
    override val fileName: String = "fixture"
    override val sha256: String = "00"
    override val containers: List<String> = files.keys.sorted()

    private val refs = files.flatMap { (c, m) -> m.map { (p, b) -> EntryRef(c, p, b.size.toLong(), b.size.toLong(), 0, 0) } }
        .sortedWith(compareBy<EntryRef> { it.container }.thenBy { it.path })

    override fun entries(): List<EntryRef> = refs

    override fun open(e: EntryRef): InputStream = ByteArrayInputStream(bytes(e, Long.MAX_VALUE))

    override fun bytes(e: EntryRef, max: Long): ByteArray = checkNotNull(files[e.container]?.get(e.path))

    override fun rawSize(container: String): Long? = raw[container]?.size?.toLong()

    override fun readRaw(container: String, offset: Long, dst: ByteArray, off: Int, len: Int): Int {
        val b = checkNotNull(raw[container])
        if (offset >= b.size) return -1
        val n = minOf(len.toLong(), b.size - offset).toInt()
        System.arraycopy(b, offset.toInt(), dst, off, n)
        return n
    }

    companion object {
        fun unzip(zip: ByteArray): Map<String, ByteArray> = buildMap {
            ZipInputStream(ByteArrayInputStream(zip)).use { z ->
                while (true) {
                    val e = z.nextEntry ?: break
                    put(e.name, z.readBytes())
                }
            }
        }

        fun apk(zip: ByteArray): MapArtifactView = MapArtifactView(InputKind.APK, mapOf("" to unzip(zip)), mapOf("" to zip))

        /** `.apks`: every inner APK (`name` → zip bytes) is its own container with raw bytes. */
        fun apks(inner: Map<String, ByteArray>): MapArtifactView =
            MapArtifactView(InputKind.APKS, mapOf("" to emptyMap<String, ByteArray>()) + inner.mapValues { unzip(it.value) }, inner)

        /** AAB: top-level files under "", each `<module>/` folder as its own container. */
        fun aab(zip: ByteArray): MapArtifactView {
            val all = unzip(zip)
            val modules = all.keys.mapNotNull { Regex("^([^/]+/)manifest/AndroidManifest\\.xml$").find(it)?.groupValues?.get(1) }.toSet()
            val byContainer = all.entries.groupBy { e -> modules.firstOrNull { e.key.startsWith(it) } ?: "" }
            return MapArtifactView(InputKind.AAB, byContainer.mapValues { (c, list) -> list.associate { it.key.removePrefix(c) to it.value } }, mapOf("" to zip))
        }
    }
}

/** A plain [AnalysisContext] with the default limits; records published facts and checkpoints. */
class FakeContext(
    override val limits: Limits = DEFAULT_LIMITS,
    private val budgetPerKind: Long = Long.MAX_VALUE,
    override val knowledge: Knowledge = Knowledge.EMPTY,
    elfLoadBytesPerElf: Long = 256L shl 20,
    override val options: AnalysisOptions = AnalysisOptions(emptyList(), false, false, "unknown", null),
    materialBytesPerEntry: Long = 128L shl 20,
) : AnalysisContext {
    override val toolInfo: ToolInfo = ToolInfo("0.1.0-test", null, PackRef("default", "2027.04.0", AS_OF, AS_OF.plusMonths(6), false), AS_OF, AS_OF)
    override val budgets: Budgets = Budgets(200_000_000, 2_000_000, 64, 20_000, 5_000_000, limits.maxPbMessages, materialBytesPerEntry, 100_000,
        limits.maxPoolStrings, elfLoadBytesPerElf, 10_000, 1L shl 30, 8)
    override val objectLimits: ObjectLimits = ObjectLimits(200_000, 1_000, 50_000, 10_000, 1_000, 1_000, 10_000)
    override val thresholds: Thresholds = BUNDLED_THRESHOLDS
    override val asOf: LocalDate = AS_OF
    /** Every `log.record` call as `code entry`. */
    val logged = mutableListOf<String>()
    override val log: DiagnosticLog = object : DiagnosticLog {
        override fun record(code: String, entry: String?) {
            logged += "$code ${entry.orEmpty()}"
        }
    }

    val published = mutableMapOf<FactKey<*>, MutableList<Any>>()
    val used = mutableMapOf<BudgetKind, Long>()

    override fun checkpoint(kind: BudgetKind, cost: Long) {
        val n = (used[kind] ?: 0) + cost
        used[kind] = n
        if (n > budgetPerKind) throw BudgetExceeded(kind.name)
    }

    @Suppress("UNCHECKED_CAST")
    override fun <T : Any> fact(key: FactKey<T>): T? = published[key]?.firstOrNull() as T?

    @Suppress("UNCHECKED_CAST")
    override fun <T : Any> facts(key: FactKey<T>): List<T> = published[key].orEmpty().map { it as T }

    override fun <T : Any> publish(key: FactKey<T>, value: T) {
        published.getOrPut(key) { mutableListOf() } += value
    }

    /** Runs every unit of [a] on [view]. */
    fun run(a: Analyzer, view: ArtifactView): List<AnalyzerResult> = a.units(view, this).map { a.analyze(it, view, this) }

    companion object {
        val AS_OF: LocalDate = LocalDate.of(2027, 1, 15)
        val DEFAULT_LIMITS = Limits(4L shl 30, 512L shl 20, 64L shl 20, 200, 300_000, 3, 2_000_000, 1_000_000, 64 * 1024, 64, 16_384, 4_294_967_296, 1_000_000, 1_000_000)

        /** The real `defaults.yaml` data (thresholds and Android defaults). */
        val BUNDLED_THRESHOLDS: Thresholds by lazy { EngineDefaults.bundled().settings().thresholds }
    }
}
