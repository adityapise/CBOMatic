package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.dex.DexAnalyzer
import dev.cbomatic.analyzers.native.NativeAnalyzer
import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.RawFinding
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView
import java.util.Base64
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json

/** Everything the material analyzer gave for one artefact. */
class MaterialRun(val findings: List<RawFinding>, val diagnostics: List<AnalyzerDiagnostic>, val signals: List<CoverageSignal>, val ctx: FakeContext) {
    inline fun <reified T : RawFinding> all(): List<T> = findings.filterIsInstance<T>()

    fun codes(): List<String> = diagnostics.map { it.code }

    /** Findings, diagnostics, signals and the log, as one serialised text (leak checks). */
    fun serialised(): String = Json.encodeToString(ListSerializer(RawFinding.serializer()), findings) + "\n" +
        diagnostics.joinToString("\n") + "\n" + signals.joinToString("\n") + "\n" + ctx.logged.joinToString("\n")
}

object MaterialTestSupport {
    /** Runs the material analyzer on an APK whose top-level files are [files]. */
    fun scanApk(files: Map<String, ByteArray>, ctx: FakeContext = FakeContext()): MaterialRun =
        run(MapArtifactView(InputKind.APK, mapOf("" to files)), ctx)

    fun run(view: MapArtifactView, ctx: FakeContext = FakeContext()): MaterialRun {
        val results = ctx.run(MaterialAnalyzer(), view)
        return MaterialRun(results.flatMap { it.findings }, results.flatMap { it.diagnostics }, results.flatMap { it.coverageSignals }, ctx)
    }

    /** PEM armour with 64-character lines. */
    fun pem(label: String, der: ByteArray): String = CertBuilder.pem(label, der)

    fun pemBytes(label: String, der: ByteArray): ByteArray = pem(label, der).toByteArray(Charsets.US_ASCII)

    fun b64(b: ByteArray): String = Base64.getEncoder().encodeToString(b)

    fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

    /** A smali `.array-data 1` body: one signed decimal byte literal per element. */
    fun smaliBytes(b: ByteArray): String = b.joinToString(" ") { "${it}t" }

    /** Runs the DEX analyzer on an APK with one `classes.dex` of [classes] (smali sources). */
    fun scanDex(vararg classes: String, ctx: FakeContext = FakeContext()): MaterialRun {
        val view = MapArtifactView(InputKind.APK, mapOf("" to mapOf("classes.dex" to DexBuilder.dex(*classes))))
        val results = ctx.run(DexAnalyzer(), view)
        return MaterialRun(results.flatMap { it.findings }, results.flatMap { it.diagnostics }, results.flatMap { it.coverageSignals }, ctx)
    }

    /** Runs the native analyzer (with the ELF material scan) on an APK whose files are [files]. */
    fun scanNative(files: Map<String, ByteArray>, ctx: FakeContext = FakeContext()): MaterialRun {
        val results = ctx.run(NativeAnalyzer(), MapArtifactView(InputKind.APK, mapOf("" to files)))
        return MaterialRun(results.flatMap { it.findings }, results.flatMap { it.diagnostics }, results.flatMap { it.coverageSignals }, ctx)
    }
}
