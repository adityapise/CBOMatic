package dev.cbomatic.analyzers.hermes

import org.junit.jupiter.api.Assumptions.assumeTrue
import java.nio.file.Path
import kotlin.test.Test

/**
 * How far the module graph understands large bundles that are not in the repository. With `CBOMATIC_HBC_BUNDLES` set to a
 * folder of `.hbc` files, [HbcMeasure] prints numbers only, no name or text of the bundle; without it, it is skipped.
 */
class HbcModulesBundleTest {
    @Test
    fun `the numbers of large bundles`() {
        val folder = System.getenv("CBOMATIC_HBC_BUNDLES")
        assumeTrue(folder != null, "CBOMATIC_HBC_BUNDLES is not set")
        val bundles = HbcMeasure.bundles(Path.of(folder!!))
        assumeTrue(bundles.isNotEmpty(), "no .hbc files in the folder")
        HbcMeasure.run(bundles)
    }
}
