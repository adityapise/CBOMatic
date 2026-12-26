package dev.cbomatic.engine.coverage

import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.CodeEntry
import dev.cbomatic.api.Coverage
import dev.cbomatic.api.CoverageEvidence
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageLevel.FULL
import dev.cbomatic.api.CoverageLevel.MINIMAL
import dev.cbomatic.api.CoverageLevel.REDUCED
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.Framework
import dev.cbomatic.api.ObfuscationEvidence
import dev.cbomatic.engine.config.EngineDefaults
import java.util.stream.Stream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource

/** A.15, one row per level condition. The level is a pure function of its input: no archive is needed. */
class CoverageLevelTest {
    companion object {
        private val t = EngineDefaults.bundled().settings().thresholds.coverage

        /** 1 MB of analysed DEX, enough CALLED occurrences, nothing else: FULL. */
        fun base(): CoverageEvidence = CoverageEvidence(
            dexAnalysed = listOf(CodeEntry("classes.dex", 1_000_000)), dexNotAnalysed = emptyList(), runtimeCode = emptyList(),
            frameworks = emptyList(), highEntropyAssets = emptyList(), hasCode = true, manifestCodeClasses = 3,
            manifestClassesMissing = emptyList(), manifestEntries = emptyList(), protectorNames = emptyList(), calledNonLibrary = 20,
            dexLoaderEntries = emptyList(), obfuscation = ObfuscationEvidence(100, 10, 0, 500, 0, 1000),
        )

        private fun signal(code: String, affects: CoverageLevel?) = CoverageSignal(code, code.lowercase(), affects, emptyList())

        private fun ev(change: CoverageEvidence.() -> CoverageEvidence) = CoverageInput(base().change(), emptyList(), emptyList())

        private fun row(name: String, level: CoverageLevel, code: String?, input: CoverageInput) = Arguments.of(name, level, code, input)

        private val obfNone = ObfuscationEvidence(100, 10, 0, 500, 0, 1000)
        private val hea = listOf(CodeEntry("assets/blob.bin", 200_000))
        private val dexLoader = listOf("classes.dex")

        @JvmStatic
        fun rows(): Stream<Arguments> = Stream.of(
            row("nothing → FULL", FULL, null, ev { this }),
            row("MANIFEST-CLASSES-MISSING (application class) → MINIMAL", MINIMAL, CoverageCalculator.MANIFEST_CLASSES_MISSING,
                ev { copy(manifestClassesMissing = listOf("com.x.App"), manifestEntries = listOf("AndroidManifest.xml"), manifestEntryPointsMissing = listOf("com.x.App")) }),
            row("MANIFEST-CLASSES-MISSING (leftover component + DYNAMIC-LOAD) → MINIMAL", MINIMAL, CoverageCalculator.MANIFEST_CLASSES_MISSING,
                ev { copy(manifestClassesMissing = listOf("com.x.Preview"), manifestEntries = listOf("AndroidManifest.xml"), dexLoaderEntries = listOf("classes.dex")) }),
            row("MANIFEST-CLASSES-MISSING (leftover component + named protector) → MINIMAL", MINIMAL, CoverageCalculator.MANIFEST_CLASSES_MISSING,
                ev { copy(manifestClassesMissing = listOf("com.x.Preview"), manifestEntries = listOf("AndroidManifest.xml"), protectorNames = listOf("acme")) }),
            row("MANIFEST-CLASSES-MISSING (leftover component + OBF-DECRYPTOR) → MINIMAL", MINIMAL, CoverageCalculator.MANIFEST_CLASSES_MISSING,
                ev { copy(manifestClassesMissing = listOf("com.x.Preview"), manifestEntries = listOf("AndroidManifest.xml"), obfuscation = ObfuscationEvidence(100, 10, 400, 500, 0, 1000)) }),
            row("CODE-SHARE 49.99% → MINIMAL", MINIMAL, CoverageCalculator.CODE_SHARE,
                ev { copy(dexAnalysed = listOf(CodeEntry("classes.dex", 4_999)), dexNotAnalysed = listOf(CodeEntry("classes2.dex", 5_001))) }),
            row("CODE-SHARE 50.00% → REDUCED", REDUCED, CoverageCalculator.CODE_SHARE,
                ev { copy(dexAnalysed = listOf(CodeEntry("classes.dex", 5_000)), dexNotAnalysed = listOf(CodeEntry("classes2.dex", 5_000))) }),
            row("CODE-SHARE 94.99% → REDUCED", REDUCED, CoverageCalculator.CODE_SHARE,
                ev { copy(dexAnalysed = listOf(CodeEntry("classes.dex", 9_499)), dexNotAnalysed = listOf(CodeEntry("classes2.dex", 501))) }),
            row("CODE-SHARE 95.00% → FULL", FULL, CoverageCalculator.CODE_SHARE,
                ev { copy(dexAnalysed = listOf(CodeEntry("classes.dex", 9_500)), dexNotAnalysed = listOf(CodeEntry("classes2.dex", 500))) }),
            row("FRAMEWORK code > DEX → MINIMAL", MINIMAL, Framework.FLUTTER.signal,
                ev { copy(runtimeCode = listOf(CodeEntry("lib/arm64-v8a/libapp.so", 1_000_001, Framework.FLUTTER)), frameworks = listOf(Framework.FLUTTER)) }),
            row("FRAMEWORK code <= DEX → code share decides (REDUCED)", REDUCED, CoverageCalculator.CODE_SHARE,
                ev { copy(runtimeCode = listOf(CodeEntry("assets/index.android.bundle", 400_000, Framework.RN)), frameworks = listOf(Framework.RN)) }),
            row("PROTECTOR-NAMED, >= 5 CALLED → REDUCED", REDUCED, CoverageCalculator.PROTECTOR_NAMED + "acme", ev { copy(protectorNames = listOf("acme"), calledNonLibrary = 5) }),
            row("PROTECTOR-NAMED, < 5 CALLED → MINIMAL", MINIMAL, CoverageCalculator.PROTECTOR_NAMED + "acme", ev { copy(protectorNames = listOf("acme"), calledNonLibrary = 4) }),
            row("PROTECTOR-GENERIC (HEA + loader, decryptor), >= 5 CALLED → REDUCED", REDUCED, CoverageCalculator.PROTECTOR_GENERIC,
                ev { copy(highEntropyAssets = hea, dexLoaderEntries = dexLoader, obfuscation = obfNone.copy(decryptorMaxSites = 300, constStringMethods = 1000)) }),
            row("PROTECTOR-GENERIC, < 5 CALLED → MINIMAL", MINIMAL, CoverageCalculator.PROTECTOR_GENERIC,
                ev { copy(highEntropyAssets = hea, dexLoaderEntries = dexLoader, obfuscation = obfNone.copy(decryptorMaxSites = 300, constStringMethods = 1000), calledNonLibrary = 0) }),
            row("SINGLE-SPLIT → MINIMAL", MINIMAL, "SINGLE-SPLIT", CoverageInput(base(), listOf(signal("SINGLE-SPLIT", MINIMAL)), emptyList())),
            row("SPLITS-MISSING → REDUCED", REDUCED, "SPLITS-MISSING", CoverageInput(base(), listOf(signal("SPLITS-MISSING", REDUCED)), emptyList())),
            row("OBF-STRINGS > 25% → REDUCED", REDUCED, CoverageCalculator.OBF_STRINGS, ev { copy(obfuscation = obfNone.copy(stringsCounted = 100, stringsHighEntropy = 26)) }),
            row("OBF-STRINGS exactly 25% → FULL", FULL, null, ev { copy(obfuscation = obfNone.copy(stringsCounted = 100, stringsHighEntropy = 25)) }),
            row("OBF-DECRYPTOR 200 sites, 20% → REDUCED", REDUCED, CoverageCalculator.OBF_DECRYPTOR,
                ev { copy(obfuscation = obfNone.copy(decryptorMaxSites = 200, constStringMethods = 1000)) }),
            row("OBF-DECRYPTOR 199 sites → FULL", FULL, null, ev { copy(obfuscation = obfNone.copy(decryptorMaxSites = 199, constStringMethods = 100)) }),
            row("OBF-DECRYPTOR below 20% of const-string methods → FULL", FULL, null, ev { copy(obfuscation = obfNone.copy(decryptorMaxSites = 200, constStringMethods = 1001)) }),
            row("OBF-REFLECTION 10 per 1000 methods → REDUCED", REDUCED, CoverageCalculator.OBF_REFLECTION, ev { copy(obfuscation = obfNone.copy(reflectionSites = 10, methods = 1000)) }),
            row("OBF-REFLECTION 9 per 1000 methods → FULL", FULL, null, ev { copy(obfuscation = obfNone.copy(reflectionSites = 9, methods = 1000)) }),
            row("HIGH-ENTROPY-ASSET alone → FULL (note only)", FULL, CoverageCalculator.HIGH_ENTROPY_ASSET, ev { copy(highEntropyAssets = hea) }),
            row("ENCRYPTED-CODE-SUSPECTED (HEA + loader) → counted, REDUCED", REDUCED, CoverageCalculator.ENCRYPTED_CODE,
                ev { copy(highEntropyAssets = hea, dexLoaderEntries = dexLoader) }),
            row("DYNAMIC-LOAD (off-chain DEX signal) → REDUCED", REDUCED, "DYNAMIC-LOAD", CoverageInput(base(), listOf(signal("DYNAMIC-LOAD", REDUCED)), emptyList())),
            row("DYNAMIC-LOAD (DexClassLoader call) → REDUCED", REDUCED, CoverageCalculator.DYNAMIC_LOAD, ev { copy(dexLoaderEntries = dexLoader) }),
            row("ANALYZER-FAILURE → REDUCED", REDUCED, CoverageCalculator.ANALYZER_FAILURE,
                CoverageInput(base(), emptyList(), listOf(AnalyzerDiagnostic("dex", "DEX-MALFORMED", DiagnosticStatus.FAILED, listOf("classes2.dex"))))),
            row("budget hit → REDUCED", REDUCED, CoverageCalculator.ANALYZER_FAILURE,
                CoverageInput(base(), emptyList(), listOf(AnalyzerDiagnostic("dex", "BUDGET", DiagnosticStatus.BUDGET_EXCEEDED, listOf("classes.dex"))))),
            row("SKIPPED diagnostic → FULL", FULL, null,
                CoverageInput(base(), emptyList(), listOf(AnalyzerDiagnostic("material", "X", DiagnosticStatus.SKIPPED, listOf("a"))))),
            row("LIMIT-HIT → REDUCED", REDUCED, "LIMIT-HIT", CoverageInput(base(), listOf(signal("LIMIT-HIT", REDUCED)), emptyList())),
            row("ANOMALOUS-INPUT → REDUCED", REDUCED, "ANOMALOUS-INPUT", CoverageInput(base(), listOf(signal("ANOMALOUS-INPUT", REDUCED)), emptyList())),
            row("SCAN-ABORTED → MINIMAL", MINIMAL, CoverageCalculator.SCAN_ABORTED, CoverageInput(null, emptyList(), emptyList(), scanAborted = true)),
            row("FINDINGS-CAPPED → REDUCED", REDUCED, CoverageCalculator.FINDINGS_CAPPED, CoverageInput(base(), emptyList(), emptyList(), findingsDropped = 3)),
            row("NO-CODE (hasCode=false) → FULL", FULL, CoverageCalculator.NO_CODE, ev { copy(dexAnalysed = emptyList(), hasCode = false) }),
            row("NO-CODE (no manifest class needs code) → FULL", FULL, CoverageCalculator.NO_CODE, ev { copy(dexAnalysed = emptyList(), manifestCodeClasses = 0) }),
            row("NO-CODE-FOUND → MINIMAL", MINIMAL, CoverageCalculator.NO_CODE_FOUND, ev { copy(dexAnalysed = emptyList()) }),
            row("INFO signals (CONST-BUDGET-METHODS, MATERIAL-TRUNCATED) → FULL", FULL, "MATERIAL-TRUNCATED",
                CoverageInput(base(), listOf(signal("CONST-BUDGET-METHODS", null), signal("MATERIAL-TRUNCATED", null)), emptyList())),
            row("--force-anomalous caps at REDUCED", REDUCED, CoverageCalculator.ANOMALOUS_INPUT, CoverageInput(base(), emptyList(), emptyList(), anomalousInput = true)),
            row("MINIMAL wins over REDUCED", MINIMAL, "SINGLE-SPLIT",
                CoverageInput(base(), listOf(signal("SPLITS-MISSING", REDUCED), signal("SINGLE-SPLIT", MINIMAL)), emptyList())),
        )
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("rows")
    fun `A15 level conditions`(name: String, level: CoverageLevel, code: String?, input: CoverageInput) {
        val c = CoverageCalculator.compute(input, t)
        assertEquals(level, c.level, "$name: ${c.signals}")
        if (code != null) assertTrue(c.signals.any { it.code == code }, "$name: $code missing in ${c.signals.map { it.code }}")
    }

    @Test
    fun `the thresholds come from defaults yaml with the A15 values`() {
        assertEquals(listOf(5000L, 9500L), listOf(t.codeShareMinimalBelowBp, t.codeShareReducedBelowBp))
        assertEquals(5, t.protectorMinCalled)
        assertEquals(Triple(64L * 1024, 1024 * 1024, 7.9), Triple(t.highEntropyAssetMinBytes, t.highEntropyWindowBytes, t.highEntropyAssetBits))
        assertEquals(Triple(24, 4.4, 25), Triple(t.obfStringMinLength, t.obfStringEntropyBits, t.obfStringSharePercent))
        assertEquals(Triple(200, 20, 10), Triple(t.obfDecryptorMinSites, t.obfDecryptorSharePercent, t.obfReflectionPerThousandMethods))
    }

    @Test
    fun `the level is a pure function - same input, same coverage, signals sorted and merged`() {
        val input = CoverageInput(
            base().copy(dexLoaderEntries = dexLoader, highEntropyAssets = hea),
            listOf(signal("LIMIT-HIT", REDUCED), CoverageSignal("LIMIT-HIT", "limit-hit", null, listOf("b")), signal("ANOMALOUS-INPUT", REDUCED)),
            emptyList(),
        )
        val a = CoverageCalculator.compute(input, t)
        assertEquals(a, CoverageCalculator.compute(input, t))
        assertEquals(a.signals.sortedWith(compareBy({ it.code }, { it.detail })), a.signals)
        val merged = a.signals.single { it.code == "LIMIT-HIT" }
        assertEquals(REDUCED to listOf("b"), merged.affects to merged.entries)
    }

    @Test
    fun `encrypted assets count as not-analysed code bytes`() {
        val c = CoverageCalculator.compute(ev { copy(highEntropyAssets = hea, dexLoaderEntries = dexLoader) }, t)
        assertEquals(1_000_000L to 1_200_000L, c.codeBytesAnalysed to c.codeBytesTotal)
        assertTrue(CoverageNotes.ENCRYPTED_CODE in c.notAnalysed)
        val noteOnly = CoverageCalculator.compute(ev { copy(highEntropyAssets = hea) }, t)
        assertEquals(1_000_000L to 1_000_000L, noteOnly.codeBytesAnalysed to noteOnly.codeBytesTotal)
        assertNull(noteOnly.signals.single { it.code == CoverageCalculator.HIGH_ENTROPY_ASSET }.affects)
    }

    /** A.15 as changed 23 Dec 2026 (T11: K-9 Mail and FluffyChat had one leftover component class, not packed). */
    @Test
    fun `a leftover non-entry-point component alone is a note naming the class, the level stays FULL`() {
        val c = CoverageCalculator.compute(ev { copy(manifestClassesMissing = listOf("com.x.PreviewActivity"), manifestEntries = listOf("AndroidManifest.xml")) }, t)
        assertEquals(FULL, c.level)
        val s = c.signals.single { it.code == CoverageCalculator.MANIFEST_CLASSES_MISSING }
        assertNull(s.affects)
        assertTrue("com.x.PreviewActivity" in s.detail, s.detail)
        assertEquals(listOf("AndroidManifest.xml"), s.entries)
    }

    @Test
    fun `an off-chain DEX reported by the DEX analyzer counts as the other protector signal`() {
        val e = base().copy(manifestClassesMissing = listOf("com.x.Preview"), manifestEntries = listOf("AndroidManifest.xml"))
        val offChain = CoverageSignal(CoverageCalculator.DYNAMIC_LOAD, "DEX outside the ART chain", REDUCED, listOf("assets/x.dex"))
        val c = CoverageCalculator.compute(CoverageInput(e, listOf(offChain), emptyList()), t)
        assertEquals(MINIMAL, c.signals.single { it.code == CoverageCalculator.MANIFEST_CLASSES_MISSING }.affects)
    }

    @Test
    fun `the note names at most ten classes`() {
        val names = (10..22).map { "com.x.C$it" }
        val s = CoverageCalculator.compute(ev { copy(manifestClassesMissing = names, manifestEntries = listOf("AndroidManifest.xml")) }, t)
            .signals.single { it.code == CoverageCalculator.MANIFEST_CLASSES_MISSING }
        assertTrue(s.detail.endsWith("com.x.C19 and 3 more"), s.detail)
    }

    @Test
    fun `a named protector or missing manifest classes also make high-entropy assets code`() {
        val named = CoverageCalculator.compute(ev { copy(highEntropyAssets = hea, protectorNames = listOf("acme")) }, t)
        val missing = CoverageCalculator.compute(ev { copy(highEntropyAssets = hea, manifestClassesMissing = listOf("a.B"), manifestEntries = listOf("AndroidManifest.xml")) }, t)
        listOf(named, missing).forEach { assertEquals(1_200_000L, it.codeBytesTotal) }
    }

    @Test
    fun `notAnalysed always holds the fixed texts, plus the framework line`() {
        val plain = CoverageCalculator.compute(ev { this }, t)
        assertEquals(listOf(CoverageNotes.CONSTANT_TRACKING, CoverageNotes.NOT_COVERED, CoverageNotes.OTHER_NATIVE).sorted(), plain.notAnalysed)
        val flutter = CoverageCalculator.compute(
            ev { copy(runtimeCode = listOf(CodeEntry("lib/x86_64/libapp.so", 10, Framework.FLUTTER)), frameworks = listOf(Framework.FLUTTER)) }, t,
        )
        assertTrue(CoverageNotes.frameworkNotAnalysed(Framework.FLUTTER) in flutter.notAnalysed)
        assertTrue(CoverageNotes.FLUTTER_PLUGIN_DEX in flutter.signals.single { it.code == "FRAMEWORK-FLUTTER" }.detail)
    }

    @Test
    fun `code share uses floor basis points and prints two decimals`() {
        assertEquals(9740L, CoverageNotes.basisPoints(9_740_999, 10_001_000), "floor, never rounded up")
        assertEquals("97.40", CoverageNotes.share(9740))
        assertEquals("0.05", CoverageNotes.share(5))
        assertEquals("100.00", CoverageNotes.share(CoverageNotes.basisPoints(0, 0)))
        val c = CoverageCalculator.compute(ev { copy(runtimeCode = listOf(CodeEntry("assets/index.android.bundle", 400_000, Framework.RN)), frameworks = listOf(Framework.RN)) }, t)
        assertEquals("71.42% of code bytes analysed (1000000 of 1400000)", c.signals.single { it.code == CoverageCalculator.CODE_SHARE }.detail)
    }

    @Test
    fun `writer texts - empty group, protected input, W003`() {
        val minimal = Coverage(MINIMAL, 1200, 10_000, listOf(signal("SINGLE-SPLIT", MINIMAL)), emptyList())
        assertEquals("No Algorithms found in analysed code (coverage: MINIMAL, 12.00% of code bytes).", CoverageNotes.emptyGroup("Algorithms", minimal))
        assertEquals("Ask the vendor for the same release built without Acme (docs/which-file.md)", CoverageNotes.protectedGuidance("Acme"))
        val w003 = "CBM-W003 - not all of the app's code could be read, so this list is a lower bound: "
        assertEquals(listOf("${w003}coverage MINIMAL, 12.00% of code bytes analysed. See the Coverage section."), CoverageNotes.w003(minimal))
        assertEquals(emptyList(), CoverageNotes.w003(Coverage(FULL, 1, 1, emptyList(), emptyList())))
        val protectedCov = minimal.copy(signals = listOf(signal("PROTECTOR-NAMED:Acme", REDUCED)))
        assertTrue(CoverageNotes.w003(protectedCov).single().endsWith(" Ask the vendor for the same release built without Acme (docs/which-file.md)."))
        val noCode = Coverage(MINIMAL, 0, 0, listOf(signal(CoverageNotes.NO_CODE_FOUND, MINIMAL)), emptyList())
        assertEquals("No Keys found in analysed code (coverage: MINIMAL, 0.00% of code bytes).", CoverageNotes.emptyGroup("Keys", noCode))
    }

    @Test
    fun `W003 for a cross-platform app is the section 5_7 text`() {
        val c = CoverageCalculator.compute(
            ev { copy(runtimeCode = listOf(CodeEntry("lib/arm64-v8a/libapp.so", 5_000_000, Framework.FLUTTER)), frameworks = listOf(Framework.FLUTTER)) }, t,
        )
        assertEquals(MINIMAL, c.level)
        assertEquals(
            listOf(
                "CBM-W003 - not all of the app's code could be read, so this list is a lower bound: " +
                    "Flutter app: Dart code is not analysed by CBOMatic v0.1. The CBOM lists what DEX, native strings, NSC, signing and " +
                    "files show. Exit 5 (coverage too low) is the default for MINIMAL coverage; use `--fail-on-coverage none` in CI once you " +
                    "have read the coverage section. See the Coverage section.",
            ),
            CoverageNotes.w003(c),
        )
    }

    @Test
    fun `no evidence - the level comes from the other signals only`() {
        val c = CoverageCalculator.compute(CoverageInput(null, emptyList(), emptyList()), t)
        assertEquals(Triple(FULL, 0L, 0L), Triple(c.level, c.codeBytesAnalysed, c.codeBytesTotal))
    }
}
