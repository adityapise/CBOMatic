package dev.cbomatic.engine.policy

import dev.cbomatic.engine.runner.UsageException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Rule YAML → JsonElement → strict decode (A.4); every problem is `CBM-E011` with the rule id and the field. */
class RuleYamlLoaderTest {
    private val head = "schemaVersion: 1\npack: { id: t, version: \"1\", date: 2027-01-01, reviewBy: 2027-07-01 }\n"

    private fun load(rules: String, params: String = "") =
        RuleYamlLoader.load((head + params + "rules:\n" + rules).toByteArray(Charsets.UTF_8), "t.yaml", custom = false)

    private fun problem(rules: String, params: String = ""): String {
        val e = assertFailsWith<UsageException> { load(rules, params) }
        assertEquals("CBM-E011", e.code)
        return e.message.orEmpty()
    }

    private val ok = "  - { id: WEAK-DES, match: { base: DES }, status: WEAK_NOW, severity: MEDIUM, actionOwner: vendor-now }\n"

    @Test
    fun `a valid pack loads with its header`() {
        val p = load(ok)
        assertEquals("t", p.ref.id)
        assertEquals("2027-07-01", p.ref.reviewBy.toString())
        assertFalse(p.ref.custom)
        assertTrue(p.warnings.isEmpty())
        assertEquals(listOf("WEAK-DES"), p.enabledRules.map { it.id })
    }

    @Test
    fun `the test pack used by the other tests loads`() {
        assertTrue(Fx.pack.enabledRules.size > 20)
    }

    @Test
    fun `an unknown rule field is CBM-E011 naming the rule and the field`() {
        val m = problem("  - { id: WEAK-DES, match: { base: DES }, status: WEAK_NOW, severity: MEDIUM, actionOwner: vendor-now, colour: red }\n")
        assertTrue(m.contains("Rule WEAK-DES") && m.contains("'colour'"), m)
    }

    @Test
    fun `unknown fields at pack level and in nested objects are named`() {
        val root = assertFailsWith<UsageException> {
            RuleYamlLoader.load("schemaVersion: 1\nfoo: 1\npack: { id: t, version: 1, date: 2027-01-01, reviewBy: 2027-07-01 }\nrules: []\n".toByteArray(), "t", false)
        }
        assertTrue(root.message.orEmpty().contains("Pack: unknown field 'foo'"), root.message)
        val version = assertFailsWith<UsageException> {
            RuleYamlLoader.load("schemaVersion: 1\npack: { id: t, version: 1, date: 2027-01-01, reviewBy: 2027-07-01 }\nrules: []\n".toByteArray(), "t", false)
        }
        assertTrue(version.message.orEmpty().contains("'pack.version'"), version.message)
        val nested = problem("  - { id: WEAK-DES, match: { base: DES }, status: WEAK_NOW, severity: MEDIUM, actionOwner: vendor-now, deadline: { date: 2030-01-01, when: x } }\n")
        assertTrue(nested.contains("'deadline.when'") || nested.contains("deadline"), nested)
    }

    @Test
    fun `deadlines are checked - fields, conditions, order and the older deadline`() {
        fun rule(more: String) = "  - { id: WEAK-DES, match: { base: DES }, status: WEAK_NOW, severity: MEDIUM, actionOwner: vendor-now, $more }\n"
        val rest = "{ appliesTo: rest, deprecated_after: 2028, disallowed_after: 2032, jurisdiction: US }"
        val good = load(rule("deadlines: [ { if: { keySize: { lt: 64 } }, appliesTo: short, disallowed_now: true }, $rest ]")).pack.rules.single()
        assertEquals(listOf(true to null, false to 2032), good.deadlines.map { it.disallowedNow to it.disallowedAfter })
        mapOf(
            "deadline: { disallowed_after: 2030 }, deadlines: [ $rest ]" to "has both 'deadline' and 'deadlines'",
            "deadlines: [ { appliesTo: x, when: 1 } ]" to "unknown field 'deadlines[0].when'",
            "deadlines: [ x ]" to "deadlines[0] must be a map",
            "deadlines: { appliesTo: x }" to "field 'deadlines' has a wrong type or value",
            "deadlines: [ { appliesTo: x, disallowed_after: soon } ]" to "field 'deadlines' has a wrong type or value",
            "deadlines: [ { if: { colour: red }, appliesTo: x }, $rest ]" to "unknown match key 'colour'",
            "deadlines: [ { disallowed_now: true } ]" to "missing field 'deadlines[0].appliesTo'",
            "deadlines: [ $rest, $rest ]" to "deadlines[0] has no 'if', so it must be the last entry",
            "deadlines: [ { appliesTo: x, deprecated_now: true, deprecated_after: 2028 } ]" to "has both 'deprecated_now' and 'deprecated_after'",
            "deadlines: [ { appliesTo: x, disallowed_now: true, disallowed_after: 2028 } ]" to "has both 'disallowed_now' and 'disallowed_after'",
        ).forEach { (yaml, want) ->
            val m = problem(rule(yaml))
            assertTrue(m.contains("Rule WEAK-DES") && m.contains(want), "$yaml: $m")
        }
    }

    @Test
    fun `an unknown match key is rejected`() {
        val m = problem("  - { id: WEAK-DES, match: { colour: DES }, status: WEAK_NOW, severity: MEDIUM, actionOwner: vendor-now }\n")
        assertTrue(m.contains("Rule WEAK-DES") && m.contains("colour"), m)
    }

    @Test
    fun `a YAML alias is rejected`() {
        val e = assertFailsWith<UsageException> {
            RuleYamlLoader.load((head + "x: &a { base: DES }\nrules:\n  - { id: WEAK-DES, match: *a, status: WEAK_NOW, severity: MEDIUM, actionOwner: vendor-now }\n").toByteArray(), "t", false)
        }
        assertEquals("CBM-E011", e.code)
    }

    @Test
    fun `a cut-off escape at the end of the file is not valid YAML`() {
        for (escape in listOf("\\u", "\\x", "\\U0010")) {
            val e = assertFailsWith<UsageException> { RuleYamlLoader.load("- \"$escape".toByteArray(), "t", false) }
            assertTrue(e.message.orEmpty().contains("not valid YAML"), e.message)
        }
    }

    @Test
    fun `nesting deeper than 64 levels is rejected before it exhausts the stack`() {
        for (open in listOf("[", "{a: ")) {
            val e = assertFailsWith<UsageException> { RuleYamlLoader.load(open.repeat(100_000).toByteArray(), "t", false) }
            assertTrue(e.message.orEmpty().contains("nested deeper than 64 levels"), e.message)
        }
        val ok = problem("  - { id: WEAK-DES, match: ${"{ not: ".repeat(40)}{ colour: x }${" }".repeat(40)}, severity: MEDIUM, actionOwner: vendor-now }\n")
        assertTrue(ok.contains("colour"), ok)
    }

    @Test
    fun `an unknown parameter reference is rejected`() {
        val m = problem("  - { id: WEAK-PBKDF-ITER, match: { iterations: { lt: \$params.nope } }, status: WEAK_NOW, severity: MEDIUM, actionOwner: vendor-now }\n")
        assertTrue(m.contains("nope"), m)
    }

    @Test
    fun `duplicate ids, bad dates, misplaced quantumStatus and missing severity are rejected`() {
        assertTrue(problem(ok + ok).contains("duplicate rule id"))
        assertTrue(problem("  - { id: WEAK-DES, effective: 2027-13-01, match: { base: DES }, status: WEAK_NOW, severity: MEDIUM, actionOwner: vendor-now }\n").contains("effective"))
        assertTrue(problem("  - { id: WEAK-DES, quantumStatus: QUANTUM_VULNERABLE, match: { base: DES }, status: WEAK_NOW, severity: MEDIUM, actionOwner: vendor-now }\n").contains("quantumStatus"))
        assertTrue(problem("  - { id: WEAK-DES, match: { base: DES }, status: WEAK_NOW, actionOwner: vendor-now }\n").contains("severity"))
        assertTrue(problem("  - { id: WEAK-DES, hndlRaise: true, match: { base: DES }, status: WEAK_NOW, severity: MEDIUM, actionOwner: vendor-now }\n").contains("hndlRaise"))
    }

    @Test
    fun `a wrong enum value names the field`() {
        val m = problem("  - { id: WEAK-DES, match: { base: DES }, status: BROKEN, severity: MEDIUM, actionOwner: vendor-now }\n")
        assertTrue(m.contains("'status'"), m)
    }

    @Test
    fun `numbers keep their YAML type - a float parameter compares with a number`() {
        val p = load(ok, params = "params: { ratio: 0.5, n: 3 }\n")
        assertEquals("0.5", p.pack.params.getValue("ratio").content)
        assertEquals("3", p.pack.params.getValue("n").content)
    }
}
