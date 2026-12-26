package dev.cbomatic.tools.corpus

import dev.cbomatic.tools.iana.Csv
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.Locale
import org.snakeyaml.engine.v2.api.Load
import org.snakeyaml.engine.v2.api.LoadSettings

/** One row of `corpus/fdroid.csv` (DESIGN A.18). */
public data class CorpusApp(
    val id: String,
    val packageName: String,
    val versionCode: Long,
    val url: String,
    val sha256: String,
    val licence: String,
    val flutter: Boolean,
    val labelled: Boolean,
    val notes: String,
) {
    /** Name of the APK in the cache folder; `fetch.sh` and `fetch.ps1` use the same one. */
    val fileName: String get() = "${packageName}_$versionCode.apk"
}

/** Reads `corpus/fdroid.csv` strictly: a wrong column, hash, URL or an empty licence stops the run. */
public object CorpusManifest {
    public val COLUMNS: List<String> = listOf("id", "packageName", "versionCode", "url", "sha256", "licence", "flutter", "labelled", "notes")
    private val ID = Regex("^[a-z0-9]+$")
    private val PACKAGE = Regex("^[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)+$")
    private val SHA256 = Regex("^[0-9a-f]{64}$")

    public fun load(file: Path): List<CorpusApp> = parse(Files.readString(file))

    public fun parse(text: String): List<CorpusApp> {
        val rows = Csv.parse(text)
        require(rows.firstOrNull() == COLUMNS) { "fdroid.csv: the header must be ${COLUMNS.joinToString(",")}" }
        val apps = rows.drop(1).mapIndexed { i, r -> app(r, "fdroid.csv row ${i + 1}") }
        require(apps.map { it.id }.toSet().size == apps.size) { "fdroid.csv: duplicate id" }
        return apps
    }

    private fun app(r: List<String>, at: String): CorpusApp {
        require(r.size == COLUMNS.size) { "$at: ${r.size} cells instead of ${COLUMNS.size}" }
        require(ID.matches(r[0])) { "$at: bad id" }
        require(PACKAGE.matches(r[1])) { "$at: bad packageName" }
        require(r[3].startsWith("https://f-droid.org/")) { "$at: the url is not on f-droid.org" }
        require(SHA256.matches(r[4])) { "$at: bad sha256" }
        require(r[5].isNotBlank()) { "$at: no licence" }
        val version = requireNotNull(r[2].toLongOrNull()) { "$at: bad versionCode" }
        return CorpusApp(r[0], r[1], version, r[3], r[4], r[5], flag(r[6], at), flag(r[7], at), r[8])
    }

    private fun flag(text: String, at: String): Boolean = requireNotNull(text.toBooleanStrictOrNull()) { "$at: '$text' is not true or false" }
}

/** YAML of the repo's own corpus and fixture files; same limits as the shipped loader (no aliases, 5 MiB). */
internal object CorpusYaml {
    private const val LIMIT = 5 * 1024 * 1024

    fun load(file: Path): Any? {
        val settings = LoadSettings.builder().setMaxAliasesForCollections(0).setCodePointLimit(LIMIT).setAllowDuplicateKeys(false)
            .setLabel(file.fileName.toString()).build()
        return Load(settings).loadFromString(Files.readString(file))
    }

    fun map(value: Any?, at: String): Map<*, *> = requireNotNull(value as? Map<*, *>) { "$at: expected a map" }

    fun list(value: Any?, at: String): List<*> = requireNotNull(value as? List<*>) { "$at: expected a list" }
}

internal fun sha256Of(file: Path): String {
    val digest = MessageDigest.getInstance("SHA-256")
    Files.newInputStream(file).use { input ->
        val buffer = ByteArray(1 shl 16)
        while (true) {
            val n = input.read(buffer)
            if (n < 0) break
            digest.update(buffer, 0, n)
        }
    }
    return digest.digest().joinToString("") { String.format(Locale.ROOT, "%02x", it.toInt() and 0xff) }
}
