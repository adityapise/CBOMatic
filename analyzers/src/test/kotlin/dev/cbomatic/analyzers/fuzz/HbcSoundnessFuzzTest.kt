package dev.cbomatic.analyzers.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.analyzers.hermes.HbcChoices
import dev.cbomatic.analyzers.hermes.HbcSimulation
import dev.cbomatic.analyzers.material.HermesFiles

/**
 * Finds wrong values, where the other Hermes targets only find crashes and endless work: the input chooses a function and
 * what happens while it runs, and what the dataflow says of each call must be true.
 */
class HbcSoundnessFuzzTest {
    @FuzzTest
    fun run(data: ByteArray) {
        for (version in HermesFiles.VERSIONS) HbcSimulation(version, HbcChoices(data)).check(runs = 3)
    }
}
