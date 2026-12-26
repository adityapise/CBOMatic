package dev.cbomatic.engine.runner

import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.InputKind
import java.io.InputStream

/** Test-only view with no entries (was the P03a stub). */
class FakeArtifactView(override val fileName: String, override val sha256: String) : ArtifactView {
    override val kind: InputKind = when (fileName.substringAfterLast('.', "").lowercase()) {
        "aab" -> InputKind.AAB
        "apks" -> InputKind.APKS
        else -> InputKind.APK
    }
    override val containers: List<String> = listOf("")

    override fun entries(): List<EntryRef> = emptyList()

    override fun open(e: EntryRef): InputStream = throw NoSuchElementException("no entries before P04a")

    override fun bytes(e: EntryRef, max: Long): ByteArray = throw NoSuchElementException("no entries before P04a")
}
