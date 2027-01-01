package dev.cbomatic.engine.policy

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** §7.5 wording over the default pack: banned words, the fixed PQC phrase, one-sentence whatToDo, regulatory scope. */
class DefaultPackWordingTest {
    private val pack = PackFixtures.pack.pack
    private val raw = requireNotNull(javaClass.getResourceAsStream(RuleYamlLoader.DEFAULT_RESOURCE)).use { String(it.readBytes(), Charsets.UTF_8) }

    /** Every text a rule can put into an output. */
    private fun texts(r: Rule): List<String> = listOfNotNull(r.title, r.message, r.whatToDo) + r.sources + listOfNotNull(r.deadline?.jurisdiction) + r.deadlines.flatMap { listOfNotNull(it.appliesTo, it.jurisdiction) }

    @Test
    fun `no banned word appears anywhere in the pack file`() {
        val found = BANNED.filter { it.containsMatchIn(raw) }.map { it.pattern }
        assertEquals(emptyList(), found)
    }

    @Test
    fun `no banned word appears in any rule text`() {
        val found = pack.rules.flatMap { r -> texts(r).flatMap { t -> BANNED.filter { it.containsMatchIn(t) }.map { "${r.id}: ${it.pattern}" } } }
        assertEquals(emptyList(), found)
    }

    @Test
    fun `PQC rules use the fixed phrase`() {
        // PQC-TLS-GROUPS is about a setting, not an algorithm: it must not read as proof of use (C18).
        val pqc = pack.rules.filter { it.id.startsWith("PQC-") && it.id != "PQC-TLS-GROUPS" }
        assertEquals(3, pqc.size)
        pqc.forEach { assertEquals("PQC algorithm (NIST FIPS 203/204/205). Keep crypto-agile.", it.message, it.id) }
    }

    @Test
    fun `every hit-producing rule has a message and one plain whatToDo sentence`() {
        val bad = pack.rules.filter { it.kind != RuleKind.ANNOTATION }.mapNotNull { r ->
            val w = r.whatToDo.orEmpty()
            when {
                r.message.isNullOrBlank() -> "${r.id}: no message"
                w.isBlank() -> "${r.id}: no whatToDo"
                !w.endsWith(".") -> "${r.id}: whatToDo does not end with a full stop"
                SENTENCE_BREAK.containsMatchIn(w.dropLast(1)) -> "${r.id}: whatToDo has more than one sentence"
                else -> null
            }
        }
        assertEquals(emptyList(), bad)
    }

    @Test
    fun `regulatory sources say for whom they bind`() {
        val rbi = pack.rules.flatMap { r -> r.sources.filter { it.startsWith("RBI/") }.map { r.id to it } }
        assertTrue(rbi.isNotEmpty())
        rbi.forEach { (id, s) -> assertTrue(s.endsWith("(binding on banks; applies to vendors through their bank contract)"), "$id: $s") }
        val qsafe = PackFixtures.rule("RBI-QSAFE")
        assertEquals(SourceStatus.PROPOSED, qsafe.statusOfSource)
        assertTrue(qsafe.sources.single().contains("not binding until RBI issues directions"))
    }

    private companion object {
        val BANNED = listOf("quantum[- ]safe", "compliant", "certified", "approved").map { Regex(it, RegexOption.IGNORE_CASE) }

        /** A full stop followed by a space and a capital letter: a second sentence (abbreviations like "e.g." are not used). */
        val SENTENCE_BREAK = Regex("""[.!?]\s+[A-Z]""")
    }
}
