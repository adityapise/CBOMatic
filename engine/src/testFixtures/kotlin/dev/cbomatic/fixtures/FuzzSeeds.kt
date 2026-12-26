package dev.cbomatic.fixtures

import java.nio.file.Files
import java.nio.file.Path

/**
 * The committed seed inputs of a Jazzer target (A.18): `src/test/resources/<package>/<Class>Inputs/<method>/`, the folder
 * Jazzer reads in regression mode. [sync] checks them; with `-PwriteFuzzSeeds` it first writes the seeds that are missing.
 * An existing file is never overwritten, so crash inputs and reviewed seeds stay as they are.
 */
object FuzzSeeds {
    const val WRITE_PROPERTY: String = "cbomatic.writeFuzzSeeds"

    /** Seeds are small: the mutator works on short inputs, and they live in git. */
    private const val MAX_BYTES = 64 * 1024L
    private val NAME = Regex("[a-z0-9][a-z0-9._-]*")

    /** Returns the problems found: a missing, oversized or badly named seed of [target]. */
    fun sync(target: Class<*>, method: String, seeds: Map<String, ByteArray>): List<String> {
        val dir = Path.of("src", "test", "resources").resolve(target.name.replace('.', '/') + "Inputs").resolve(method)
        if (System.getProperty(WRITE_PROPERTY) == "true") {
            Files.createDirectories(dir)
            seeds.forEach { (name, bytes) -> dir.resolve(name).let { if (Files.notExists(it)) Files.write(it, bytes) } }
        }
        val files = if (Files.isDirectory(dir)) Files.list(dir).use { s -> s.sorted().toList() } else emptyList()
        val names = files.map { it.fileName.toString() }
        val label = "${target.simpleName}/$method"
        return (seeds.keys - names.toSet()).sorted().map { "$label: seed $it is missing (run with -PwriteFuzzSeeds)" } +
            names.filterNot { NAME.matches(it) }.map { "$label: bad file name $it" } +
            files.filter { Files.size(it) > MAX_BYTES }.map { "$label: ${it.fileName} is larger than 64 KiB" }
    }
}
