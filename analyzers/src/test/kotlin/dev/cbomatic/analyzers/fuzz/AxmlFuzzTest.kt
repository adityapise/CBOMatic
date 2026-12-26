package dev.cbomatic.analyzers.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.analyzers.manifest.ApkFrontEnd
import dev.cbomatic.fixtures.android.FakeContext

/** §10 #13 AXML/ARSC front end (ARSCLib behind the chunk check): the input as the manifest, as the table and as an XML resource. */
class AxmlFuzzTest {
    @FuzzTest
    fun load(data: ByteArray) {
        val app = FuzzApp.apk
        load(data, app.arsc, app.manifest)
        load(app.manifest, data, app.manifest)
        load(app.manifest, app.arsc, data)
    }

    private fun load(manifest: ByteArray, arsc: ByteArray, xml: ByteArray) = FuzzApp.exercise {
        val read = { path: String ->
            when (path) {
                "AndroidManifest.xml" -> manifest
                "resources.arsc" -> arsc
                else -> xml
            }
        }
        ApkFrontEnd(read, FakeContext.DEFAULT_LIMITS.maxPoolStrings).load()
    }
}
