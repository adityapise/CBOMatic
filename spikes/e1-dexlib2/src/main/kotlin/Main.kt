package e1

import com.android.tools.smali.dexlib2.DexFileFactory
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.VersionMap
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.dexbacked.raw.HeaderItem
import java.io.File
import java.security.MessageDigest
import java.util.zip.Adler32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

// M0-01 spike (throwaway): does dexlib2 3.0.10 parse DEX 039/040/041 and R8 full-mode output?

/** Opens the logical DEX whose header is at [headerOffset] inside a 041 container (protected ctor). */
class ContainerSection(opcodes: Opcodes, buf: ByteArray, headerOffset: Int) :
    DexBackedDexFile(opcodes, buf, 0, true, headerOffset)

data class Stats(
    val input: String,
    val section: String,
    val version: Int,
    val classes: Int,
    val methods: Int,
    val instructions: Long,
    val strings: Int,
    val methodErrors: Int,
    val firstErrors: List<String>,
    val millis: Long,
)

fun sha256(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

fun walk(input: String, section: String, dex: DexBackedDexFile, version: Int, start: Long): Stats {
    var classes = 0
    var methods = 0
    var instructions = 0L
    var errors = 0
    val first = mutableListOf<String>()
    for (c in dex.classes) {
        classes++
        for (m in c.methods) {
            methods++
            try {
                val impl = m.implementation ?: continue
                for (i in impl.instructions) {
                    instructions++
                    i.opcode // force decode
                }
                impl.tryBlocks.size
            } catch (t: Throwable) {
                errors++
                if (first.size < 3) first += "${t.javaClass.name}: ${t.message}"
            }
        }
    }
    return Stats(input, section, version, classes, methods, instructions, dex.stringSection.size, errors, first,
        (System.nanoTime() - start) / 1_000_000)
}

/** Walks every logical DEX in one physical file (041 container: next header at offset + file_size). */
fun walkRaw(label: String, bytes: ByteArray, out: MutableList<Stats>, notes: MutableList<String>) {
    var offset = 0
    var n = 0
    while (offset < bytes.size) {
        val version = HeaderItem.getVersion(bytes, offset)
        val start = System.nanoTime()
        val dex = try {
            if (offset == 0) DexBackedDexFile(Opcodes.forDexVersion(version), bytes, 0)
            else ContainerSection(Opcodes.forDexVersion(version), bytes, offset)
        } catch (t: Throwable) {
            notes += "$label @$offset: open failed: ${t.javaClass.name}: ${t.message}"
            return
        }
        val tag = "section $n @$offset (first=${dex.isDexContainerFirstEntry}, last=${dex.isDexContainerLastEntry})"
        out += walk(label, tag, dex, version, start)
        n++
        if (version < 41) break
        val size = dex.fileSize
        if (size <= 0) {
            notes += "$label: file_size $size at $offset, stop"
            break
        }
        offset += size
    }
}

fun makeSynthetic040(inputs: File, notes: MutableList<String>) {
    val src = File(inputs, "d8-api30-spaced/classes.dex")
    if (!src.isFile) {
        notes += "synthetic 040: source missing"
        return
    }
    val b = src.readBytes()
    b[4] = '0'.code.toByte()
    b[5] = '4'.code.toByte()
    b[6] = '0'.code.toByte()
    val adler = Adler32().apply { update(b, 12, b.size - 12) }.value
    for (i in 0 until 4) b[8 + i] = ((adler ushr (8 * i)) and 0xff).toByte()
    val dir = File(inputs, "synthetic-v040").apply { mkdirs() }
    File(dir, "classes.dex").writeBytes(b)
    notes += "synthetic 040: d8-api30-spaced/classes.dex with magic set to 040, Adler-32 fixed, SHA-1 not updated"
}

/** Packs generated DEX files into APK-like zips so the ZipDexContainer path is tested too. */
fun makeZip(inputs: File, name: String, entries: Map<String, String>): File {
    val dir = File(inputs.parentFile, "inputs-zip").apply { mkdirs() }
    val zip = File(dir, name)
    ZipOutputStream(zip.outputStream()).use { z ->
        for ((entry, rel) in entries) {
            z.putNextEntry(ZipEntry(entry))
            z.write(File(inputs, rel).readBytes())
            z.closeEntry()
        }
    }
    return zip
}

fun main(args: Array<String>) {
    val inputsDir = File(args[0])
    val ownerDir = File(args[1])
    val notes = mutableListOf<String>()
    makeSynthetic040(inputsDir, notes)
    notes += "VersionMap.mapDexVersionToApi: " + (35..42).joinToString { "$it->${VersionMap.mapDexVersionToApi(it)}" }

    val out = mutableListOf<Stats>()
    val hashes = sortedMapOf<String, String>()
    val dexFiles = inputsDir.walkTopDown().filter { it.isFile && it.name.endsWith(".dex") }.sortedBy { it.path }.toList()
    for (f in dexFiles) {
        val label = f.relativeTo(inputsDir).invariantSeparatorsPath
        val bytes = f.readBytes()
        hashes[label] = sha256(bytes)
        walkRaw(label, bytes, out, notes)
        // What the plain factory call sees (no container walk).
        try {
            val d = DexFileFactory.loadDexFile(f, null)
            notes += "$label: DexFileFactory.loadDexFile -> ${d.classes.size} classes"
        } catch (t: Throwable) {
            notes += "$label: DexFileFactory.loadDexFile failed: ${t.javaClass.name}: ${t.message}"
        }
    }
    val generatedZips = listOf(
        makeZip(inputsDir, "r8-full-big.apk", mapOf("classes.dex" to "r8-full-big-api26/classes.dex")),
        makeZip(inputsDir, "v041-container.apk", mapOf("classes.dex" to "d8-api36-v041-container/classes.dex")),
    )
    val apks = (ownerDir.listFiles() ?: emptyArray())
        .filter { it.isFile && it.extension.lowercase() in setOf("apk", "zip") }
        .sortedBy { it.name } + generatedZips
    for (apk in apks) {
        val tag = if (apk in generatedZips) "zip" else "input"
        hashes["$tag/${apk.name}"] = sha256(apk.readBytes())
        val c = DexFileFactory.loadDexContainer(apk, null)
        for (name in c.dexEntryNames.sorted()) {
            val start = System.nanoTime()
            try {
                val dex = c.getEntry(name)?.dexFile ?: error("no entry $name")
                val version = HeaderItem.getVersion(dex.buffer.buf, dex.buffer.baseOffset)
                out += walk("$tag/${apk.name}", "$name via ZipDexContainer", dex, version, start)
            } catch (t: Throwable) {
                notes += "$tag/${apk.name}!$name failed: ${t.javaClass.name}: ${t.message}"
            }
        }
    }

    println("| input | section | ver | classes | methods | instructions | string ids | method errors | ms |")
    println("|---|---|---|---|---|---|---|---|---|")
    for (s in out) {
        println(
            "| ${s.input} | ${s.section} | ${s.version} | ${s.classes} | ${s.methods} | ${s.instructions} | " +
                "${s.strings} | ${s.methodErrors} | ${s.millis} |",
        )
        s.firstErrors.forEach { println("|   error: $it |") }
    }
    println()
    println("SHA-256:")
    hashes.forEach { (k, v) -> println("  $v  $k") }
    println()
    println("Notes:")
    notes.forEach { println("  - $it") }
}
