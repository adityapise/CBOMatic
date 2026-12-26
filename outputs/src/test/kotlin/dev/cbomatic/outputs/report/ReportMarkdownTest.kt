package dev.cbomatic.outputs.report

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.Component
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.RuleDeadline
import dev.cbomatic.api.Severity
import dev.cbomatic.api.TopActionRef
import dev.cbomatic.api.Usage
import dev.cbomatic.outputs.Fx
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ReportMarkdownTest {
    private fun report(configure: (dev.cbomatic.outputs.csv.OutputContext) -> dev.cbomatic.outputs.csv.OutputContext = { it }) =
        ReportMarkdown.text(Fx.ctx(configure = configure))

    @Test
    fun `first line is the coverage level and share with the confidential banner`() {
        val lines = report().split('\n')
        assertEquals("> Coverage: FULL (97.40% of code bytes) · Confidential: contains security-sensitive information", lines[0])
        assertEquals("# CBOMatic report: `com.example.bank` `4.2.0` (420)", lines[2])
        val inv = Fx.inventory(level = CoverageLevel.MINIMAL)
        assertTrue(ReportMarkdown.text(Fx.ctx(inv)).startsWith("> Coverage: MINIMAL (97.40% of code bytes) · Confidential"))
    }

    @Test
    fun `headings are the fixed A_10 texts in order`() {
        val headings = report().split('\n').filter { it.startsWith("#") && !it.startsWith("### Algorithms: ") && !it.startsWith("### Keys: ") &&
            !it.startsWith("### Protocols: ") && !it.startsWith("### Certificates: ") }
        assertEquals(
            listOf(
                "# CBOMatic report: `com.example.bank` `4.2.0` (420)", "## Header", "## Summary", "### Counts by status, quantum status and severity",
                "### Fix before release", "### Plan (dated)", "### Depends on Android/Play or a library owner", "### Information", "### Top 5 actions",
                "### Dated deadlines", "## Assets", "## Library capabilities (not evidence of use)", "## Protector findings", "## Coverage",
                "## Method and limits", "## Disclaimer",
            ),
            headings,
        )
    }

    @Test
    fun `each asset is a two-column table followed by its rule hits, groups in Table 9 order`() {
        val t = report()
        val assetHeadings = t.split('\n').filter { it.matches(Regex("^### (Algorithms|Keys|Protocols|Certificates): .*")) }
        // Within a group, assets are sorted by name (lower-case), so `=HYPERLINK…` comes before `AES-256-GCM`.
        assertEquals("### Algorithms: `=HYPERLINK(\"http://x.example\",\"a,b\")` (`${Fx.HOSTILE}`)", assetHeadings.first())
        assertTrue("### Algorithms: `AES-256-GCM` (`${Fx.AES}`)" in assetHeadings, assetHeadings.toString())
        val groups = assetHeadings.map { it.removePrefix("### ").substringBefore(':') }
        assertEquals(groups.sortedBy { listOf("Algorithms", "Keys", "Protocols", "Certificates").indexOf(it) }, groups)
        assertFalse(assetHeadings.any { Fx.MLKEM in it }, "CAPABILITY-only assets are in Library capabilities")
        val block = t.substringAfter("### Algorithms: `RSA-1024` (`${Fx.RSA}`)\n").substringBefore("\n### ")
        assertTrue(block.startsWith("\n| Field | Value |\n|---|---|\n| Status | WEAK_NOW |\n| Quantum status | QUANTUM_VULNERABLE |\n"), block)
        assertTrue(block.contains("- HIGH `WEAK-RSA-1024` (Fix before release): message of WEAK\\_RSA\\_1024".replace("WEAK\\_RSA\\_1024", "WEAK-RSA-1024")), block)
        assertTrue(block.contains("CWE: `CWE-326`."), block)
    }

    @Test
    fun `summary counts, vendor groups, top actions and dated deadlines`() {
        val t = report {
            it.copy(
                topActions = listOf(TopActionRef(Fx.SECRET, Fx.hit("FIND-HARDCODED-KEY", Severity.CRITICAL, ActionOwner.VENDOR_NOW))),
                deadlines = listOf(RuleDeadline("QV-RSA", 2030, 2035, "US (NIST IR 8547), reference"), RuleDeadline("NOT-HIT", 2030, null, null)),
            )
        }
        assertTrue(t.contains("| Status | Assets |\n|---|---|\n| WEAK_NOW | 4 |"), t)
        assertTrue(t.contains("| Quantum status | Assets |\n|---|---|\n| QUANTUM_VULNERABLE | 7 |"), t)
        assertTrue(t.contains("| Severity | Rule hits |\n|---|---|\n| CRITICAL | 1 |\n| HIGH | 1 |\n| MEDIUM | 1 |"), t)
        val fix = t.substringAfter("### Fix before release\n\n").substringBefore("\n\n###")
        assertEquals(2, fix.lines().size, fix)
        assertTrue(fix.lines()[0].startsWith("- CRITICAL `FIND-HARDCODED-KEY` on asset `aes-128-bit-hardcoded-key`") || fix.lines()[0].startsWith("- CRITICAL `FIND-HARDCODED-KEY`"), fix)
        val depends = t.substringAfter("### Depends on Android/Play or a library owner\n\n").substringBefore("\n\n###")
        assertTrue(depends.contains("`LIB-OKHTTP-OLD` (Depends on a library owner) on component `okhttp`"), depends)
        assertTrue(t.contains("### Top 5 actions\n\n1. CRITICAL `FIND-HARDCODED-KEY` on `"), t)
        assertTrue(t.contains("| `QV-RSA` | 2030 | 2035 | US (NIST IR 8547), reference |"), t)
        assertFalse(t.contains("NOT-HIT"), "deadlines only for rules that hit")
    }

    @Test
    fun `capabilities, protector and coverage sections`() {
        val guard = Component("comp:protector:dexguard:000000000000000f", ComponentKind.PROTECTOR, "DexGuard", "9.1", null, "android", emptyList())
        val pAsset = Fx.asset(
            "alg:des:ffffffffffffffff", AssetType.ALGORITHM, Fx.alg("DES", "DES", "DES", "block-cipher"),
            listOf(Fx.occ("classes9.dex", guard, Usage.CALLED)), hits = listOf(Fx.hit("WEAK-DES", Severity.MEDIUM, ActionOwner.LIBRARY_OWNER)),
        )
        val base = Fx.inventory(assets = Fx.allAssets() + pAsset, level = CoverageLevel.REDUCED)
        val inv = base.copy(
            components = (base.components + guard).sortedBy { it.ref },
            coverage = base.coverage.copy(signals = listOf(CoverageSignal("PROTECTOR-NAMED:DexGuard", "", CoverageLevel.REDUCED, emptyList()))),
        )
        val t = ReportMarkdown.text(Fx.ctx(inv))
        val caps = t.substringAfter("## Library capabilities (not evidence of use)\n\n").substringBefore("\n## ")
        assertTrue(caps.contains("- `ML-KEM-768` (`${Fx.MLKEM}`) in `libcrypto.so`"), caps)
        assertTrue(caps.contains("Component note MEDIUM `LIB-OKHTTP-OLD` on `okhttp`"), caps)
        val prot = t.substringAfter("## Protector findings\n\n").substringBefore("\n## ")
        assertTrue(prot.contains("- Protector `DexGuard 9.1`"), prot)
        assertTrue(prot.contains("- MEDIUM `WEAK-DES` on `DES`"), prot)
        assertFalse(t.substringBefore("## Protector findings").contains("WEAK-DES"), "protector findings stay out of the app's sections")
        val cov = t.substringAfter("## Coverage\n\n").substringBefore("\n## ")
        assertTrue(cov.startsWith("Coverage: REDUCED (97.40% of code bytes analysed: 9740 of 10000 bytes). Scan complete: yes."), cov)
        assertTrue(cov.contains("| `PROTECTOR-NAMED:DexGuard` | REDUCED |  |"), cov)
        assertTrue(cov.contains("Ask the vendor for the same release built without `DexGuard` (docs/which-file.md)."), cov)
        assertTrue(cov.contains("Analyzer failures: none."))
    }

    @Test
    fun `method and limits text is identical across two different inputs`() {
        fun section(t: String) = t.substringAfter("## Method and limits\n\n").substringBefore("\n## Disclaimer")
        val a = ReportMarkdown.text(Fx.ctx())
        val other = Fx.inventory(assets = Fx.allAssets().take(2), level = CoverageLevel.MINIMAL, notes = emptyList())
        val b = ReportMarkdown.text(Fx.ctx(other.copy(subject = other.subject.copy(fileName = "other.aab", appId = "org.other"))))
        assertTrue(a != b)
        assertEquals(section(a), section(b))
        assertEquals(ReportMarkdown.METHOD_AND_LIMITS + "\n", section(a))
        assertTrue(section(a).startsWith("Method and limits, text version ${ReportMarkdown.METHOD_VERSION}."))
        listOf("quantum-safe", "compliant", "certified", "approved").forEach { assertFalse(a.contains(it, ignoreCase = true), it) }
    }

    @Test
    fun `disclaimer section has the input parts in code spans`() {
        val t = report()
        val d = t.substringAfter("## Disclaimer\n\n")
        assertTrue(d.startsWith("Generated by CBOMatic `0.1.0` with rule pack `2026.12.0` on reproducible build, evaluated as of 2027-04-16, from static analysis of `bank-release.apk`"), d)
        assertTrue(t.endsWith("statements.\n"))
        assertFalse(t.contains('\r'))
    }
}
