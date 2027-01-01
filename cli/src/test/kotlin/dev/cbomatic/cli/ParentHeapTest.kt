package dev.cbomatic.cli

import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.KeyKind
import dev.cbomatic.api.Location
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.Usage
import dev.cbomatic.api.WorkUnit
import dev.cbomatic.engine.runner.ChildArgs
import dev.cbomatic.engine.runner.ChildLauncher
import dev.cbomatic.engine.runner.DefaultChildLauncher
import dev.cbomatic.engine.runner.Spool
import dev.cbomatic.engine.runner.SpoolRecord
import dev.cbomatic.engine.runner.SpoolWriter
import dev.cbomatic.engine.runner.UnitStatus
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.outputs.xlsx.StrictXlsx
import java.lang.management.ManagementFactory
import java.lang.management.MemoryType
import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64
import java.util.Date
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread
import kotlin.system.exitProcess
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x509.Time
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource

/**
 * §10 #12, second half of M0 E12: the parent has `-Xmx512m` (A.17). When the child dies after a complete spool, the
 * parent merges it, runs the policy and writes every output within that heap, up to and above the A.5 caps (FIX01). The
 * probe is its own JVM with [PROBE_HEAP_MB], less than the parent has, so a pass proves the margin; the measured peaks
 * are printed.
 */
class ParentHeapTest {
    @TempDir
    lateinit var dir: Path

    /** What the parent reads: [build] is the input file, [flood] the findings the child leaves in the spool instead of a scan's. */
    enum class Input(val fileName: String, val build: () -> ByteArray, val flood: Flood? = null, val options: List<String> = emptyList()) {
        /** The largest table of contents and entry list that the parent itself reads. */
        TOC_BOMB("app.apks", HostileFixture.TOC_MESSAGE_BOMB.build),

        /** The most findings a scan keeps (A.5), each one its own key asset: twice the asset cap. */
        KEYS_AT_CAP("app.apk", { BaseApp.apk().build() }, Flood(Kind.KEY, FINDINGS_CAP)),
        KEYS_ABOVE_CAP("app.apk", { BaseApp.apk().build() }, Flood(Kind.KEY, FINDINGS_CAP + EXTRA)),

        /** Certificates are the largest findings, and each one is two assets of its own. */
        CERTIFICATES_ABOVE_CAP("app.apk", { BaseApp.apk().build() }, Flood(Kind.CERTIFICATE, FINDINGS_CAP + EXTRA)),

        /** Every key in its own native library: as many components as findings, ten times the component cap. */
        COMPONENTS_ABOVE_CAP("app.apk", { BaseApp.apk().build() }, Flood(Kind.LIBRARY_KEY, FINDINGS_CAP + EXTRA)),

        /** The workbook on top of all other outputs: 20 000 assets, every sheet written twice (X01). */
        WORKBOOK("app.apk", { BaseApp.apk().build() }, Flood(Kind.KEY, EXTRA), listOf("--format", "all,xlsx")),
    }

    enum class Kind { KEY, CERTIFICATE, LIBRARY_KEY }

    data class Flood(val kind: Kind, val findings: Int)

    @ParameterizedTest
    @EnumSource(Input::class)
    fun `the parent fallback stays within its 512 MB heap`(input: Input) {
        val file = Files.write(dir.resolve(input.fileName), input.build())
        val work = Files.createDirectories(dir.resolve("work"))
        val log = dir.resolve("probe.txt")
        val process = ProcessBuilder(DefaultChildLauncher.javaBinary(), "-Xmx${PROBE_HEAP_MB}m", ParentHeapProbe::class.java.name, work.toString(), file.toString(), input.name)
            .apply { environment()["CLASSPATH"] = System.getProperty("java.class.path") }
            .redirectErrorStream(true).redirectOutput(log.toFile()).start()
        val code = process.waitFor()
        val text = Files.readString(log)
        assertEquals(4, code, text.takeLast(3_000))
        assertTrue("OutOfMemoryError" !in text, text.takeLast(3_000))
        val out = work.resolve("out")
        val summary = SummaryView.read(out.resolve("internal/summary.json"))
        assertEquals(4, summary.exitCode)
        val spool = Files.readAllLines(out.resolve(OutputFolder.SCAN_LOG)).single { it.startsWith(DyingChild.PREFIX) }
        println("ParentHeapTest $input: ${text.lines().single { it.startsWith("peak heap") }}; $spool; input ${Files.size(file)} bytes")
        if (input == Input.WORKBOOK) {
            // Below the asset cap: every key is in the Keys sheet (disclaimer, options, header, rows, footnote block).
            assertTrue(StrictXlsx.parts(Files.readAllBytes(out.resolve("submission/cbom.xlsx"))).getValue("xl/worksheets/sheet3.xml").size > EXTRA * 100)
        } else if (input.flood == null) {
            CbomCheck.assertAllValid(work)
        } else {
            caps(input.flood, summary, out)
        }
    }

    /** Every cap is applied and reported, and the CBOM is complete up to them. */
    private fun caps(flood: Flood, summary: SummaryView, out: Path) {
        val above = flood.findings - FINDINGS_CAP
        assertEquals(above > 0, "FINDINGS-CAPPED" in summary.signals)
        assertTrue("ASSET-CAP BUDGET_EXCEEDED" in summary.diagnostics, summary.diagnostics.toString())
        assertTrue("LIMIT-HIT" in summary.signals)
        val report = Files.newBufferedReader(out.resolve("internal/report.md")).useLines { lines -> lines.filter { "dropped above the" in it }.toList() }
        assertEquals(above > 0, report.any { "$above findings dropped above the findings cap" in it }, report.toString())
        assertTrue(report.any { "assets dropped above the asset cap" in it }, report.toString())
        val manyComponents = flood.kind == Kind.LIBRARY_KEY
        assertEquals(manyComponents, "COMPONENT-CAP BUDGET_EXCEEDED" in summary.diagnostics, summary.diagnostics.toString())
        assertEquals(manyComponents, report.any { "components dropped above the component cap" in it }, report.toString())
        val shortened = Files.createDirectories(dir.resolve("shortened")).resolve("cbom.cdx.json")
        val (assets, components) = shorten(out.resolve("submission/cbom.cdx.json"), shortened)
        assertEquals(ASSET_CAP, assets)
        assertTrue(if (manyComponents) components == COMPONENT_CAP else components < COMPONENT_CAP, "$components components")
        assertEquals(1, CbomCheck.assertAllValid(shortened.parent).size)
    }

    /**
     * Copies the CBOM [from] with only the first [SHOWN] elements of its two long arrays to [to], because the whole
     * document as a tree does not fit into the test JVM. Every component is still parsed on its own; returns the number
     * of cryptographic assets and of the other components.
     */
    private fun shorten(from: Path, to: Path): Pair<Int, Int> {
        var assets = 0
        var components = 0
        var array: String? = null
        var index = 0
        val element = StringBuilder()
        Files.newBufferedReader(from).use { reader ->
            Files.newBufferedWriter(to).use { writer ->
                reader.forEachLine { line ->
                    val open = ARRAY.matchEntire(line)
                    when {
                        array == null -> {
                            writer.append(line).append('\n')
                            if (open != null) {
                                array = open.groupValues[1]
                                index = 0
                            }
                        }
                        line == "  ]," -> {
                            writer.append('\n').append(line).append('\n')
                            array = null
                        }
                        else -> {
                            element.append(line).append('\n')
                            if (line == "    }" || line == "    },") {
                                val one = element.toString().trimEnd().removeSuffix(",")
                                element.clear()
                                val crypto = "cryptoProperties" in Json.parseToJsonElement(one).jsonObject
                                if (array == "components") if (crypto) assets++ else components++
                                if (index < SHOWN) writer.append(if (index == 0) "" else ",\n").append(one)
                                index++
                            }
                        }
                    }
                }
            }
        }
        return assets to components
    }

    companion object {
        /** `findings-per-scan`, `assets-per-inventory` and `components-per-inventory` of `defaults.yaml` (A.5). */
        const val FINDINGS_CAP: Int = 100_000
        private const val ASSET_CAP = 50_000
        private const val COMPONENT_CAP = 10_000
        private const val EXTRA = 20_000
        private const val PROBE_HEAP_MB = 448
        private const val SHOWN = 500
        private val ARRAY = Regex("""  "(components|dependencies)": \[""")
    }
}

/** The parent of one scan whose child dies after filling the spool; prints the peak heap use and exits with the scan's code. */
object ParentHeapProbe {
    @JvmStatic
    fun main(args: Array<String>) {
        val heap = ManagementFactory.getMemoryMXBean()
        val pools = ManagementFactory.getMemoryPoolMXBeans().filter { it.type == MemoryType.HEAP }
        // Sampled as one number: the pools' own peaks belong to different moments, so their sum can exceed the limit.
        val used = AtomicLong()
        val live = AtomicLong()
        thread(isDaemon = true) {
            while (true) {
                used.accumulateAndGet(heap.heapMemoryUsage.used, ::maxOf)
                live.accumulateAndGet(pools.sumOf { it.collectionUsage?.used ?: 0L }, ::maxOf)
                Thread.sleep(10)
            }
        }
        val input = ParentHeapTest.Input.valueOf(args[2])
        val launcher = input.flood?.let { SpoolFloodChild.launcher(it) } ?: HostileScan.DYING
        val (code, rec) = CliFx.unchecked(Path.of(args[0]), "scan", args[1], "-o", "out", *input.options.toTypedArray(), launcher = launcher)
        println(rec.errText.takeLast(ERROR_CHARS))
        println("peak heap: ${used.get() shr 20} MB used, ${live.get() shr 20} MB live after a collection, limit ${Runtime.getRuntime().maxMemory() shr 20} MB")
        exitProcess(code)
    }

    private const val ERROR_CHARS = 10_000
}

/**
 * A child that writes a spool of the given size and dies. It writes one unit at a time: neither this JVM nor the test
 * ever holds the whole input.
 */
object SpoolFloodChild {
    private const val PER_UNIT = 1_000
    private const val ANALYZER = "material"

    fun launcher(flood: ParentHeapTest.Flood): ChildLauncher = ChildLauncher { argsFile, tempDir ->
        val lines = Files.readAllLines(argsFile).flatMap {
            if (it == ChildArgs.MAIN_CLASS) listOf(SpoolFloodChild::class.java.name, flood.kind.name, flood.findings.toString()) else listOf(it)
        }
        Files.write(argsFile, lines)
        DefaultChildLauncher.start(argsFile, tempDir)
    }

    @JvmStatic
    fun main(args: Array<String>) {
        val kind = ParentHeapTest.Kind.valueOf(args[0])
        val units = args[1].toInt() / PER_UNIT
        val spool = Path.of(args[2]).resolveSibling(Spool.DIR)
        val writer = SpoolWriter(spool, Long.MAX_VALUE)
        val files = List(units) { "assets/material/bundle-$it.pem" }
        writer.writeUnits(files.map { WorkUnit(ANALYZER, it, listOf(EntryRef("", it, 1, 1, 0, 0)), 1) })
        files.forEachIndexed { u, file ->
            val findings = CertBuilder.rsaSpkis(PER_UNIT, seed = u + 1L).mapIndexed { i, spki -> finding(kind, Location(file, "object-$i", i.toLong()), spki) }.toList()
            writer.writeResult(SpoolRecord(1, ANALYZER, 1, file, UnitStatus.OK, AnalyzerResult(findings, emptyList(), emptyList())))
        }
        val bytes = HostileScan.files(spool).sumOf { Files.size(spool.resolve(it)) }
        System.err.println("${DyingChild.PREFIX}$bytes")
        System.err.flush()
        exitProcess(1)
    }

    private fun finding(kind: ParentHeapTest.Kind, loc: Location, spki: ByteArray): RawFinding {
        val base64 = Base64.getEncoder()
        return when (kind) {
            ParentHeapTest.Kind.KEY -> PublicKeyFound(loc, null, Usage.CONFIG, Confidence.HIGH, ANALYZER, base64.encodeToString(spki), KeyKind.EMBEDDED)
            ParentHeapTest.Kind.LIBRARY_KEY -> {
                val library = "lib/arm64-v8a/lib-${loc.file.filter(Char::isDigit)}-${loc.offset}.so"
                PublicKeyFound(loc, OwnerHint.NativeFile(library), Usage.CONFIG, Confidence.HIGH, ANALYZER, base64.encodeToString(spki), KeyKind.EMBEDDED)
            }
            ParentHeapTest.Kind.CERTIFICATE ->
                CertificateFound(loc, null, Usage.CONFIG, Confidence.HIGH, ANALYZER, base64.encodeToString(certificate(loc, spki)), CertRole.EMBEDDED, "pem")
        }
    }

    /** A certificate with a signature of zeros: nothing verifies it. */
    private fun certificate(loc: Location, spki: ByteArray): ByteArray {
        val sig = AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption)
        val name = X500Name("CN=${loc.symbol} of ${loc.file}, O=Example")
        val tbs = V3TBSCertificateGenerator().apply {
            setSerialNumber(ASN1Integer(loc.offset ?: 0L))
            setSignature(sig)
            setIssuer(name)
            setSubject(name)
            setStartDate(Time(Date(946_684_800_000L))) // 2000-01-01
            setEndDate(Time(Date(4_102_444_800_000L))) // 2100-01-01
            setSubjectPublicKeyInfo(SubjectPublicKeyInfo.getInstance(spki))
        }.generateTBSCertificate()
        val v = ASN1EncodableVector()
        v.add(tbs)
        v.add(sig)
        v.add(DERBitString(ByteArray(128)))
        return DERSequence(v).encoded
    }
}
