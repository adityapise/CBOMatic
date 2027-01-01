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
import kotlin.test.assertFailsWith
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
            codeAnalysed = listOf(CodeEntry("classes.dex", 1_000_000)), codeNotAnalysed = emptyList(), runtimeCode = emptyList(),
            frameworks = emptyList(), highEntropyAssets = emptyList(), hasCode = true, manifestCodeClasses = 3,
            manifestClassesMissing = emptyList(), manifestEntries = emptyList(), protectorNames = emptyList(), calledNonLibrary = 20,
            dexLoaderEntries = emptyList(), obfuscation = ObfuscationEvidence(100, 10, 0, 500, 0, 1000),
        )

        /** One of the manifest's classes, not an entry point, is in no DEX file. */
        private fun CoverageEvidence.leftover() =
            copy(manifestClassesMissing = listOf("com.x.Preview"), manifestEntries = listOf("AndroidManifest.xml"))

        /** The measured evidence of K-9 Mail 26.1 (public corpus): one leftover class of 57, everything read. */
        private fun k9() = base().copy(
            codeAnalysed = listOf(CodeEntry("classes.dex", 11_800_272)), manifestCodeClasses = 57, calledNonLibrary = 40,
            manifestClassesMissing = listOf("org.jetbrains.androidx.compose.ui.tooling.PreviewActivity"), manifestEntries = listOf("AndroidManifest.xml"),
            obfuscation = ObfuscationEvidence(3010, 217, 125, 10_218, 244, 52_194),
        )

        /** [n] of [total] manifest classes missing, none of them an entry point. */
        private fun CoverageEvidence.missingOf(n: Int, total: Int) = copy(
            manifestCodeClasses = total, manifestClassesMissing = (1..n).map { "com.x.C$it" }.sorted(), manifestEntries = listOf("AndroidManifest.xml"),
        )

        /** 2 MB of React Native code beside the 1 MB of DEX, [analysed] bytes of it analysed. */
        private fun CoverageEvidence.partlyRead(analysed: Long) = copy(
            runtimeCode = listOf(CodeEntry("assets/index.android.bundle", 2_000_000, Framework.RN, analysed)), frameworks = listOf(Framework.RN),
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
            row("leftover component + loader, 5 CALLED → REDUCED", REDUCED, CoverageCalculator.MANIFEST_CLASSES_MISSING,
                ev { leftover().copy(dexLoaderEntries = dexLoader, calledNonLibrary = 5) }),
            row("leftover component + loader, 4 CALLED → MINIMAL", MINIMAL, CoverageCalculator.MANIFEST_CLASSES_MISSING,
                ev { leftover().copy(dexLoaderEntries = dexLoader, calledNonLibrary = 4) }),
            row("leftover component + named protector, 5 CALLED → REDUCED", REDUCED, CoverageCalculator.MANIFEST_CLASSES_MISSING,
                ev { leftover().copy(protectorNames = listOf("acme"), calledNonLibrary = 5) }),
            row("leftover component + named protector, 4 CALLED → MINIMAL", MINIMAL, CoverageCalculator.MANIFEST_CLASSES_MISSING,
                ev { leftover().copy(protectorNames = listOf("acme"), calledNonLibrary = 4) }),
            row("leftover component + OBF-DECRYPTOR, 5 CALLED → REDUCED", REDUCED, CoverageCalculator.MANIFEST_CLASSES_MISSING,
                ev { leftover().copy(obfuscation = ObfuscationEvidence(100, 10, 400, 500, 0, 1000), calledNonLibrary = 5) }),
            row("leftover component + off-chain DEX, 5 CALLED → REDUCED", REDUCED, CoverageCalculator.MANIFEST_CLASSES_MISSING,
                CoverageInput(base().leftover().copy(calledNonLibrary = 5), listOf(signal("DYNAMIC-LOAD", REDUCED)), emptyList())),
            row("leftover component alone, 5 CALLED → FULL (note)", FULL, CoverageCalculator.MANIFEST_CLASSES_MISSING, ev { leftover().copy(calledNonLibrary = 5) }),
            row("leftover component alone, 4 CALLED → FULL (note)", FULL, CoverageCalculator.MANIFEST_CLASSES_MISSING, ev { leftover().copy(calledNonLibrary = 4) }),
            row("loader alone, 0 CALLED → REDUCED", REDUCED, CoverageCalculator.DYNAMIC_LOAD, ev { copy(dexLoaderEntries = dexLoader, calledNonLibrary = 0) }),
            row("application class missing + loader, many CALLED → MINIMAL", MINIMAL, CoverageCalculator.MANIFEST_CLASSES_MISSING,
                ev { leftover().copy(manifestEntryPointsMissing = listOf("com.x.Preview"), dexLoaderEntries = dexLoader, calledNonLibrary = 900) }),
            row("leftover component + loader, share under 50% → MINIMAL", MINIMAL, CoverageCalculator.CODE_SHARE,
                ev { leftover().copy(dexLoaderEntries = dexLoader, highEntropyAssets = listOf(CodeEntry("assets/blob.bin", 1_000_001))) }),
            row("leftover component + loader, runtime code > DEX → MINIMAL", MINIMAL, Framework.RN.signal,
                ev { leftover().copy(dexLoaderEntries = dexLoader, runtimeCode = listOf(CodeEntry("assets/index.android.bundle", 1_000_001, Framework.RN)), frameworks = listOf(Framework.RN)) }),
            row("K-9 Mail as measured → FULL (note)", FULL, CoverageCalculator.MANIFEST_CLASSES_MISSING, ev { k9() }),
            row("K-9 Mail plus a loader → REDUCED", REDUCED, CoverageCalculator.MANIFEST_CLASSES_MISSING, ev { k9().copy(dexLoaderEntries = dexLoader) }),
            row("50 of 57 classes missing + loader, 5 CALLED → MINIMAL", MINIMAL, CoverageCalculator.MANIFEST_CLASSES_MISSING,
                ev { missingOf(50, 57).copy(dexLoaderEntries = dexLoader, calledNonLibrary = 5) }),
            row("50 of 57 classes missing, no loader → MINIMAL", MINIMAL, CoverageCalculator.MANIFEST_CLASSES_MISSING, ev { missingOf(50, 57).copy(calledNonLibrary = 5) }),
            row("29 of 57 classes missing (just over half) → MINIMAL", MINIMAL, CoverageCalculator.MANIFEST_CLASSES_MISSING, ev { missingOf(29, 57) }),
            row("28 of 56 classes missing (exactly half) → FULL (note)", FULL, CoverageCalculator.MANIFEST_CLASSES_MISSING, ev { missingOf(28, 56) }),
            row("28 of 56 classes missing (exactly half) + loader → REDUCED", REDUCED, CoverageCalculator.MANIFEST_CLASSES_MISSING,
                ev { missingOf(28, 56).copy(dexLoaderEntries = dexLoader) }),
            row("CODE-SHARE 49.99% → MINIMAL", MINIMAL, CoverageCalculator.CODE_SHARE,
                ev { copy(codeAnalysed = listOf(CodeEntry("classes.dex", 4_999)), codeNotAnalysed = listOf(CodeEntry("classes2.dex", 5_001))) }),
            row("CODE-SHARE 50.00% → REDUCED", REDUCED, CoverageCalculator.CODE_SHARE,
                ev { copy(codeAnalysed = listOf(CodeEntry("classes.dex", 5_000)), codeNotAnalysed = listOf(CodeEntry("classes2.dex", 5_000))) }),
            row("CODE-SHARE 94.99% → REDUCED", REDUCED, CoverageCalculator.CODE_SHARE,
                ev { copy(codeAnalysed = listOf(CodeEntry("classes.dex", 9_499)), codeNotAnalysed = listOf(CodeEntry("classes2.dex", 501))) }),
            row("CODE-SHARE 95.00% → FULL", FULL, CoverageCalculator.CODE_SHARE,
                ev { copy(codeAnalysed = listOf(CodeEntry("classes.dex", 9_500)), codeNotAnalysed = listOf(CodeEntry("classes2.dex", 500))) }),
            row("FRAMEWORK code > DEX → MINIMAL", MINIMAL, Framework.FLUTTER.signal,
                ev { copy(runtimeCode = listOf(CodeEntry("lib/arm64-v8a/libapp.so", 1_000_001, Framework.FLUTTER)), frameworks = listOf(Framework.FLUTTER)) }),
            row("healthy React Native bundle of 1% of the code → REDUCED", REDUCED, Framework.RN.signal,
                ev { copy(runtimeCode = listOf(CodeEntry("assets/index.android.bundle", 10_000, Framework.RN)), frameworks = listOf(Framework.RN)) }),
            row("React Native bundle larger than DEX → MINIMAL", MINIMAL, Framework.RN.signal,
                ev { copy(runtimeCode = listOf(CodeEntry("assets/index.android.bundle", 1_000_001, Framework.RN)), frameworks = listOf(Framework.RN)) }),
            row("Flutter code of 1% keeps FULL", FULL, Framework.FLUTTER.signal,
                ev { copy(runtimeCode = listOf(CodeEntry("lib/arm64-v8a/libapp.so", 10_000, Framework.FLUTTER)), frameworks = listOf(Framework.FLUTTER)) }),
            row(".NET code of 1% keeps FULL", FULL, Framework.DOTNET.signal,
                ev { copy(runtimeCode = listOf(CodeEntry("assemblies/a.dll", 10_000, Framework.DOTNET)), frameworks = listOf(Framework.DOTNET)) }),
            row("Unity code of 1% keeps FULL", FULL, Framework.UNITY.signal,
                ev { copy(runtimeCode = listOf(CodeEntry("lib/arm64-v8a/libil2cpp.so", 10_000, Framework.UNITY)), frameworks = listOf(Framework.UNITY)) }),
            row("Cordova code of 1% keeps FULL", FULL, Framework.CORDOVA.signal,
                ev { copy(runtimeCode = listOf(CodeEntry("assets/www/a.js", 10_000, Framework.CORDOVA)), frameworks = listOf(Framework.CORDOVA)) }),
            row("React Native detected, no bundle → REDUCED", REDUCED, Framework.RN.signal, ev { copy(frameworks = listOf(Framework.RN)) }),
            row("FRAMEWORK code <= DEX → code share decides (REDUCED)", REDUCED, CoverageCalculator.CODE_SHARE,
                ev { copy(runtimeCode = listOf(CodeEntry("assets/index.android.bundle", 400_000, Framework.RN)), frameworks = listOf(Framework.RN)) }),
            row("partly analysed framework code, rest just under DEX → REDUCED", REDUCED, CoverageCalculator.CODE_SHARE, ev { partlyRead(1_000_001) }),
            row("partly analysed framework code, rest equal to DEX → REDUCED", REDUCED, CoverageCalculator.CODE_SHARE, ev { partlyRead(1_000_000) }),
            row("partly analysed framework code, rest just over DEX → MINIMAL", MINIMAL, Framework.RN.signal, ev { partlyRead(999_999) }),
            row("React Native code analysed as a whole is still REDUCED", REDUCED, Framework.RN.signal, ev { partlyRead(2_000_000) }),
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
            row("NO-CODE (hasCode=false) → FULL", FULL, CoverageCalculator.NO_CODE, ev { copy(codeAnalysed = emptyList(), hasCode = false) }),
            row("NO-CODE (no manifest class needs code) → FULL", FULL, CoverageCalculator.NO_CODE, ev { copy(codeAnalysed = emptyList(), manifestCodeClasses = 0) }),
            row("NO-CODE-FOUND → MINIMAL", MINIMAL, CoverageCalculator.NO_CODE_FOUND, ev { copy(codeAnalysed = emptyList()) }),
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
        assertEquals(5 to 5000L, t.protectorMinCalled to t.manifestMissingMinimalAboveBp)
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
    fun `a library with no class code at all is MINIMAL, an app without code stays FULL`() {
        val none = ev { copy(codeAnalysed = emptyList(), codeNotAnalysed = emptyList(), runtimeCode = emptyList(), hasCode = true, manifestCodeClasses = 0) }
        assertEquals(CoverageLevel.FULL, CoverageCalculator.compute(none, t).level)
        val library = CoverageInput(none.evidence!!.copy(codeWord = "class", codeRequired = true), none.signals, none.diagnostics)
        assertEquals(CoverageLevel.MINIMAL, CoverageCalculator.compute(library, t).level)
    }

    @Test
    fun `equal Hermes signals are merged and name their files`() {
        fun bundle(file: String) = CoverageSignal("HERMES-NOT-READ", "A bundle could not be checked.", REDUCED, listOf(file))
        val c = CoverageCalculator.compute(CoverageInput(base(), listOf(bundle("b.bundle"), bundle("a.hbc")), emptyList()), t)
        assertEquals("A bundle could not be checked. File(s): a.hbc, b.bundle", c.signals.single { it.code == "HERMES-NOT-READ" }.detail)
    }

    @Test
    fun `the React Native signal names the exception`() {
        val detail = CoverageCalculator.compute(ev { partlyRead(0) }, t).signals.single { it.code == Framework.RN.signal }.detail
        assertTrue(detail.startsWith(
            "React Native: JavaScript and Hermes code is not analysed, except calls into known builds of crypto-js, node-forge and jsencrypt in Hermes bytecode (2000000 code bytes, DEX 1000000)",
        ), detail)
    }

    @Test
    fun `React Native without a bundle says why`() {
        val c = CoverageCalculator.compute(ev { copy(frameworks = listOf(Framework.RN)) }, t)
        assertTrue("no JavaScript bundle found; it may be renamed or downloaded" in c.signals.single { it.code == Framework.RN.signal }.detail)
    }

    @Test
    fun `analysed bytes of framework code and of failed code count in the share, only the rest in the framework rule`() {
        val c = CoverageCalculator.compute(ev { partlyRead(1_000_001) }, t)
        assertEquals(2_000_001L to 3_000_000L, c.codeBytesAnalysed to c.codeBytesTotal)
        val s = c.signals.single { it.code == Framework.RN.signal }
        assertEquals(REDUCED, s.affects)
        assertTrue("(999999 code bytes, DEX 1000000)" in s.detail, s.detail)
        assertEquals(MINIMAL, CoverageCalculator.compute(ev { partlyRead(999_999) }, t).signals.single { it.code == Framework.RN.signal }.affects)
        val failed = CoverageCalculator.compute(ev { copy(codeNotAnalysed = listOf(CodeEntry("classes2.dex", 1_000, analysedBytes = 400))) }, t)
        assertEquals(1_000_400L to 1_001_000L, failed.codeBytesAnalysed to failed.codeBytesTotal)
    }

    @Test
    fun `analysed bytes outside the entry are rejected`() {
        assertFailsWith<IllegalArgumentException> { CodeEntry("a", 10, analysedBytes = 11) }
        assertFailsWith<IllegalArgumentException> { CodeEntry("a", 10, analysedBytes = -1) }
        assertEquals(10, CodeEntry("a", 10, analysedBytes = 10).analysedBytes)
    }

    @Test
    fun `an entry that is both framework code and high-entropy is counted once`() {
        val c = CoverageCalculator.compute(ev {
            copy(runtimeCode = listOf(CodeEntry("assets/blob.bin", 200_000, Framework.RN)), frameworks = listOf(Framework.RN),
                highEntropyAssets = hea, dexLoaderEntries = dexLoader)
        }, t)
        assertEquals(1_200_000, c.codeBytesTotal)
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
        assertEquals(REDUCED, c.signals.single { it.code == CoverageCalculator.MANIFEST_CLASSES_MISSING }.affects)
        assertEquals(REDUCED, c.level)
    }

    /** C01: every form names count, total and classes; REDUCED says "lower bound"; the loader signal says where. */
    @Test
    fun `each form of the missing-classes text names count, total and classes`() {
        fun detail(e: CoverageEvidence, code: String = CoverageCalculator.MANIFEST_CLASSES_MISSING) =
            CoverageCalculator.compute(CoverageInput(e, emptyList(), emptyList()), t).signals.single { it.code == code }.detail
        val e = base().leftover()
        val head = "1 of 3 manifest class(es) not defined in any loaded DEX"
        assertEquals("$head, not an entry point and no other protector signal (note only): com.x.Preview", detail(e))
        assertEquals(
            "$head, with code loading, a protector or string decryption: this inventory is a lower bound: com.x.Preview",
            detail(e.copy(dexLoaderEntries = listOf("classes.dex", "classes2.dex"))),
        )
        assertEquals(
            "$head, with code loading, a protector or string decryption, and only 4 CALLED occurrence(s) in non-library DEX: code loaded at runtime / packed: com.x.Preview",
            detail(e.copy(dexLoaderEntries = listOf("classes.dex"), calledNonLibrary = 4)),
        )
        assertEquals("$head, including the application class or a launcher activity: code loaded at runtime / packed: com.x.Preview",
            detail(e.copy(manifestEntryPointsMissing = listOf("com.x.Preview"))))
        assertEquals("2 of 3 manifest class(es) not defined in any loaded DEX, more than 50.00% of them: code loaded at runtime / packed: com.x.C1, com.x.C2", detail(base().missingOf(2, 3)))
        assertEquals("the app can load more code while it runs; such code may be missing from this list. Ask the vendor what is loaded. " +
            "Found: DexClassLoader / InMemoryDexClassLoader in classes.dex, classes2.dex",
            detail(e.copy(dexLoaderEntries = listOf("classes.dex", "classes2.dex")), CoverageCalculator.DYNAMIC_LOAD))
    }

    @Test
    fun `missing entry points are named first, also above the name limit`() {
        val names = (10..22).map { "com.x.C$it" }
        val s = CoverageCalculator.compute(
            ev { copy(manifestCodeClasses = 40, manifestClassesMissing = names, manifestEntries = listOf("AndroidManifest.xml"), manifestEntryPointsMissing = listOf("com.x.C22")) }, t,
        ).signals.single { it.code == CoverageCalculator.MANIFEST_CLASSES_MISSING }
        assertTrue(s.detail.startsWith("13 of 40 manifest class(es)"), s.detail)
        assertTrue("code loaded at runtime / packed: com.x.C22, com.x.C10, " in s.detail, s.detail)
        assertTrue(s.detail.endsWith("com.x.C18 and 3 more"), s.detail)
    }

    @Test
    fun `the note names at most ten classes`() {
        val names = (10..22).map { "com.x.C$it" }
        val s = CoverageCalculator.compute(ev { copy(manifestCodeClasses = 40, manifestClassesMissing = names, manifestEntries = listOf("AndroidManifest.xml")) }, t)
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
                    "Flutter app: Dart code is not analysed by CBOMatic. The CBOM lists what DEX, native strings, NSC, signing and " +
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

    @Test
    fun `material skipped at a limit is one plain INFO note per code and changes no level`() {
        fun skipped(analyzer: String, code: String, file: String) = AnalyzerDiagnostic(analyzer, code, DiagnosticStatus.SKIPPED, listOf(file))
        val many = skipped("material", "MATERIAL-TOO-MANY", "assets/keys.pem")
        val c = CoverageCalculator.compute(
            CoverageInput(base(), emptyList(), listOf(many, many, skipped("native", "MATERIAL-TOO-MANY", "lib/a.so"),
                skipped("material", "ASN1-MALFORMED", "assets/bad.der"), skipped("material", "PEM-MALFORMED", "assets/bad.pem"))),
            t,
        )
        assertEquals(FULL, c.level)
        val note = c.signals.single { it.code == "MATERIAL-TOO-MANY" }
        assertNull(note.affects)
        assertEquals(listOf("assets/keys.pem", "lib/a.so"), note.entries)
        assertEquals(
            "the file holds more keys, certificates or similar entries than the limit; some may not be listed. The vendor should check that file by hand. " +
                "Files: assets/keys.pem, lib/a.so",
            note.detail,
        )
        assertTrue(c.signals.none { it.code == "ASN1-MALFORMED" || it.code == "PEM-MALFORMED" }, c.signals.toString())
    }
}
