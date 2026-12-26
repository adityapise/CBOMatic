package dev.cbomatic.engine.ingest

import dev.cbomatic.api.Limits
import dev.cbomatic.api.ObjectLimits
import dev.cbomatic.engine.config.EngineDefaults
import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

object IngestTestSupport {
    private val defaults = EngineDefaults.bundled()

    fun limits(vararg overrides: Pair<String, String>): Limits = defaults.settings(overrides.toMap()).limits

    fun write(dir: Path, zip: ZipBuilder, name: String = "app.apk"): Path = dir.resolve(name).also { Files.write(it, zip.build()) }

    fun write(dir: Path, bytes: ByteArray, name: String = "app.apk"): Path = dir.resolve(name).also { Files.write(it, bytes) }

    val objectLimits: ObjectLimits = defaults.settings().objectLimits

    fun open(path: Path, limits: Limits = limits(), force: Boolean = false, spill: Path? = null, objects: ObjectLimits = objectLimits): Ingest.Opened =
        Ingest.open(path, limits, objects, spill, force)

    fun rejected(path: Path, code: String, detail: String, force: Boolean = false): IngestException {
        val e = assertFailsWith<IngestException> { open(path, force = force).close() }
        assertEquals(code to detail, e.code to e.detail, e.message)
        return e
    }
}
