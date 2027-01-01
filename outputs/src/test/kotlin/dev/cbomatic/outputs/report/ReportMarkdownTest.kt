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
                deadlines = listOf(
                    RuleDeadline("QV-RSA", 2028, 2032, "US, reference", "RSA of 2048 bits or more", ref = Fx.RSA),
                    RuleDeadline("NOT-HIT", 2030, null, null, ref = Fx.RSA),
                ),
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
        assertTrue(t.contains("| `QV-RSA` | RSA of 2048 bits or more | after 2028 | after 2032 | US, reference |"), t)
        assertFalse(t.contains("NOT-HIT"), "deadlines only for rules that hit")
    }

    @Test
    fun `dated deadlines - now, after a year and not determined`() {
        fun table(vararg d: RuleDeadline) =
            report { it.copy(deadlines = d.toList()) }.substringAfter("### Dated deadlines\n\n").substringBefore("\n\n## ")
        val us = "US (NIST)"
        assertEquals(
            """
            | Rule | Applies to | Deprecated | Disallowed | Jurisdiction |
            |---|---|---|---|---|
            | `QV-RSA` | first |  | now | US (NIST) |
            | `QV-RSA` | second | now | after 2027 | US (NIST) |
            | `QV-RSA` | third | not determined | not determined | US (NIST) |

            These NIST dates bind US federal systems; for others they are a reference. They are for new signatures, new keys and newly protected data. Deprecated means still allowed, with some risk. NIST still allows checking old signatures, recovering old keys and reading old data (legacy use).
            """.trimIndent(),
            table(
                RuleDeadline("QV-RSA", null, null, us, "first", disallowedNow = true, ref = Fx.RSA),
                RuleDeadline("QV-RSA", null, 2027, us, "second", deprecatedNow = true, ref = Fx.RSA),
                RuleDeadline("QV-RSA", null, null, us, "third", ref = Fx.RSA),
            ),
        )
        // A custom pack with the older `deadline`: what applies is not said, and nothing is said about NIST.
        assertEquals(
            "| Rule | Applies to | Deprecated | Disallowed | Jurisdiction |\n|---|---|---|---|---|\n| `QV-RSA` |  | after 2030 | after 2035 | My bank |",
            table(RuleDeadline("QV-RSA", 2030, 2035, "My bank", ref = Fx.RSA)),
        )
    }

    @Test
    fun `dated deadlines - the note on NIST only for a shown jurisdiction that names it`() {
        fun section(jurisdiction: String?) = report {
            it.copy(deadlines = listOf(RuleDeadline("QV-RSA", null, 2030, jurisdiction, "RSA", ref = Fx.RSA)))
        }.substringAfter("### Dated deadlines\n\n").substringBefore("\n\n## ")
        assertFalse("legacy use" in section("My bank"))
        assertFalse("legacy use" in section(null))
        assertTrue("legacy use" in section("US federal systems (NIST page of 30 Dec 2026), reference"))
    }

    /** [outside] has a hit of a rule that the app's own asset also hits, with other dates. */
    private fun linesBeside(outside: Component?, usage: Usage, otherAfter: Int = 2027, otherWhat: String = "P-256"): String {
        fun key(ref: String, owner: Component, use: Usage) = Fx.asset(
            ref, AssetType.ALGORITHM, Fx.alg("ECDSA", "EC", "EC", "signature"), listOf(Fx.occ("classes.dex", owner, use)),
            hits = listOf(Fx.hit("QV-EC", Severity.MEDIUM, ActionOwner.VENDOR_PLAN)),
        )
        val own = "alg:ec:aaaaaaaaaaaaaaaa"
        val other = "alg:ec:bbbbbbbbbbbbbbbb"
        val base = Fx.inventory(assets = Fx.allAssets() + key(own, Fx.APP, Usage.CALLED) + key(other, outside ?: Fx.OKHTTP, usage))
        val inv = base.copy(components = (base.components + listOfNotNull(outside)).distinct().sortedBy { it.ref })
        fun line(ref: String, after: Int, what: String) = RuleDeadline("QV-EC", null, after, "US (NIST)", what, ref = ref)
        val lines = listOf(line(other, otherAfter, otherWhat), line(own, 2032, "P-384"))
        return ReportMarkdown.text(Fx.ctx(inv) { it.copy(deadlines = lines) }).substringAfter("### Dated deadlines\n\n").substringBefore("\n\n## ")
    }

    @Test
    fun `dated deadlines - no line of an asset in the app protector`() {
        val guard = Component("comp:protector:dexguard:000000000000000f", ComponentKind.PROTECTOR, "DexGuard", "9.1", null, "android", emptyList())
        val t = linesBeside(guard, Usage.CALLED)
        assertTrue("| `QV-EC` | P-384 |  | after 2032 |" in t, t)
        assertFalse("P-256 |" in t, t)
    }

    @Test
    fun `dated deadlines - no line of an asset in library code that is not used`() {
        val t = linesBeside(null, Usage.CAPABILITY)
        assertTrue("| `QV-EC` | P-384 |  | after 2032 |" in t, t)
        assertFalse("P-256 |" in t, t)
    }

    @Test
    fun `dated deadlines - two assets with the same dates give one line`() {
        val t = linesBeside(null, Usage.CALLED, 2032, "P-384")
        assertEquals(1, t.lines().count { it.startsWith("| `QV-EC`") }, t)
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
