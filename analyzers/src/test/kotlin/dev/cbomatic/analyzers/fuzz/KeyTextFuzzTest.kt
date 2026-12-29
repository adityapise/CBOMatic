package dev.cbomatic.analyzers.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.analyzers.material.MaterialAnalyzer
import dev.cbomatic.analyzers.material.MaterialScanner
import dev.cbomatic.fixtures.android.FakeContext

/** RSA keys written as JWK or XML: any text is read without an exception. */
class KeyTextFuzzTest {
    @FuzzTest
    fun read(data: ByteArray) {
        MaterialScanner(FakeContext(), MaterialAnalyzer.ID, "assets/key", "key").scan(data.copyOf())
    }
}
