package dev.cbomatic.engine.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.engine.policy.RuleYamlLoader
import dev.cbomatic.engine.runner.UsageException
import kotlin.test.assertEquals

/** §10 #13 YAML pack loader (and [dev.cbomatic.engine.config.SafeYaml] below it): a pack, or `CBM-E011`. */
class YamlFuzzTest {
    @FuzzTest
    fun load(data: ByteArray) {
        try {
            RuleYamlLoader.load(data, "fuzz", custom = true)
        } catch (e: UsageException) {
            assertEquals(RuleYamlLoader.CODE, e.code)
        }
    }
}
