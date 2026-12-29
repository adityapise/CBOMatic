package dev.cbomatic.engine.policy

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class LibraryWordingTest {
    @Test
    fun `every reworded sentence is in the bundled pack and is replaced`() {
        val pack = RuleYamlLoader.bundled()
        fun sentences(p: LoadedPack) = p.pack.rules.flatMap { listOfNotNull(it.message, it.whatToDo) }.toSet()
        assertEquals(emptySet(), LibraryWording.sentences.keys - sentences(pack))
        val after = sentences(LibraryWording.apply(pack))
        assertTrue(after.none { it in LibraryWording.sentences.keys })
        assertTrue(after.none { "the app" in it && "app that uses" !in it }, after.filter { "the app" in it }.toString())
    }
}
