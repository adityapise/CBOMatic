package dev.cbomatic.analyzers.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.analyzers.manifest.AabFrontEnd
import dev.cbomatic.fixtures.android.AabProtoBuilder
import dev.cbomatic.fixtures.android.FakeContext

/** §10 #13 protobuf manifest/resources front end: the input as the manifest, as `resources.pb` and as an XML resource. */
class PbFuzzTest {
    @FuzzTest
    fun load(data: ByteArray) {
        load(data, TABLE, MANIFEST)
        load(MANIFEST, data, MANIFEST)
        load(MANIFEST, TABLE, data)
    }

    private fun load(manifest: ByteArray, table: ByteArray, xml: ByteArray) = FuzzApp.exercise {
        val read = { path: String ->
            when (path) {
                "manifest/AndroidManifest.xml" -> manifest
                "resources.pb" -> table
                else -> xml
            }
        }
        AabFrontEnd(read, FakeContext.DEFAULT_LIMITS.maxPbMessages) {}.load()
    }

    private companion object {
        val MANIFEST: ByteArray = AabProtoBuilder.manifest(FuzzApp.spec, FuzzApp.apk.ids).toByteArray()
        val TABLE: ByteArray = AabProtoBuilder.table(FuzzApp.spec, FuzzApp.apk.ids).toByteArray()
    }
}
