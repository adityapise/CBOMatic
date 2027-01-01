package dev.cbomatic.engine.coverage

import dev.cbomatic.api.CodeLoader
import dev.cbomatic.api.CoverageEvidence
import dev.cbomatic.api.LoaderSite
import dev.cbomatic.engine.config.EngineDefaults
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** C07: the loader sentences survive the outputs' 512-character cut, and a library is called a library. */
class LoaderTextTest {
    private fun signals(sites: List<LoaderSite>, library: Boolean = false) = CoverageCalculator.compute(
        CoverageInput(
            CoverageEvidence(
                emptyList(), emptyList(), emptyList(), emptyList(), emptyList(), true, 0, emptyList(), emptyList(), emptyList(), 0,
                emptyList(), null, codeRequired = library, loaderSites = sites.sorted(),
            ),
            emptyList(), emptyList(),
        ),
        EngineDefaults.bundled().settings().thresholds.coverage,
    ).signals.filter { it.code.startsWith("DYNAMIC-LOAD") }

    @Test
    fun `a long path keeps its end, and the method and the number survive the cut`() {
        val path = "assets/" + "d".repeat(400) + "/plugin.dex"
        val sites = (1..12).map { LoaderSite(path, CodeLoader.DelegateLastClassLoader, "com.x." + "m".repeat(180) + ".load%02d".format(it)) }
        val s = signals(sites).single()
        assertTrue(s.detail.length <= 512, "${s.detail.length}: ${s.detail}")
        assertTrue("/plugin.dex: " in s.detail && "d".repeat(160) !in s.detail, s.detail)
        assertTrue(s.detail.endsWith("m.load01 and 11 more"), s.detail)
        assertEquals(listOf(path), s.entries)
    }

    @Test
    fun `a library is called a library in both sentences`() {
        val app = LoaderSite("classes.jar", CodeLoader.PathClassLoader, "com.sdk.Plugins.load")
        val known = LoaderSite("classes.jar", CodeLoader.PathClassLoader, "okhttp3.Load.go", inLibrary = true)
        assertEquals(
            listOf(
                "DYNAMIC-LOAD" to "the library can load more code while it runs; such code may be missing from this list. " +
                    "Ask the vendor what is loaded. Found: PathClassLoader in classes.jar: com.sdk.Plugins.load",
                "DYNAMIC-LOAD-LIBRARY" to "a known library can load more code while the library runs (note only): " +
                    "PathClassLoader in classes.jar: okhttp3.Load.go",
            ),
            signals(listOf(app, known), library = true).map { it.code to it.detail }.sortedBy { it.first },
        )
    }
}
