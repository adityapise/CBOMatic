package dev.cbomatic.analyzers.hermes

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertTrue

/** What the dataflow says of a call is true each time it runs: random functions from a fixed seed, see [HbcSimulation]. */
class HbcFlowSoundnessTest {
    private fun check(version: Int) {
        val random = Random(20261227 + version)
        var checked = 0
        var known = 0
        var withoutScope = 0
        repeat(PROGRAMS) {
            val one = HbcSimulation(version, random)
            one.check(runs = 20)
            checked += one.checked
            known += one.known
            withoutScope += one.withoutScope
        }
        // The comparison is worth something only if the dataflow says something.
        val counts = "$version: $known of $checked arguments have a value, $withoutScope are closures without an environment"
        println("HbcFlowSoundnessTest $counts")
        assertTrue(checked > 100_000 && known > checked / 5 && withoutScope > 100, counts)
    }

    @Test
    fun `what is said of a call in 96 is true`() = check(96)

    @Test
    fun `what is said of a call in 98 is true`() = check(98)

    @Test
    fun `what is said of a call in 99 is true`() = check(99)

    private companion object {
        const val PROGRAMS = 10_000
    }
}
