package dev.cbomatic.cli.zoo

import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.cli.CliFx
import dev.cbomatic.cli.Golden
import dev.cbomatic.cli.SummaryView
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * The expected coverage levels of the Kotlin zoo are the ones a real scan gives (the goldens). Since the A.15 change of
 * 23 Dec 2026 (FIX04) the missing feature activity is a note: debug FULL, R8 APK REDUCED from OBF-REFLECTION.
 */
class ZooCoverageLevelTest {
    @Test
    fun `the Kotlin zoo files expect the level of their golden`() {
        val levels = mapOf(
            Golden.ZOO_KOTLIN_DEBUG to CoverageLevel.FULL,
            Golden.ZOO_KOTLIN_R8 to CoverageLevel.REDUCED,
            Golden.ZOO_KOTLIN_R8_AAB to CoverageLevel.REDUCED,
        )
        val expectedDir = CliFx.repoRoot.resolve("fixtures").resolve("expected")
        levels.forEach { (golden, level) ->
            assertEquals(level, ExpectedYaml.load(expectedDir.resolve("${golden.artefact}.expected.yaml")).coverage, golden.artefact)
            assertEquals(level.name, SummaryView.read(golden.dir.resolve("internal").resolve("summary.json")).level, golden.artefact)
        }
    }
}
