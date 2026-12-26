package e12

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.io.IOException
import java.lang.management.ManagementFactory
import java.nio.channels.FileChannel
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

// ---------------- synthetic spool model (shape of an AnalyzerResult with assets) ----------------
@Serializable data class Loc(val file: String, val cls: String, val method: String, val offset: Int)
@Serializable data class Finding(
    val bomRef: String, val ruleIds: List<String>, val assetType: String, val algorithm: String,
    val keySize: Int?, val mode: String?, val usage: String, val confidence: String,
    val location: Loc, val evidence: List<String>, val owner: String,
)
@Serializable data class AnalyzerResult(val assets: List<Finding>, val signals: List<String>)
@Serializable data class SpoolFile(
    val schemaVersion: Int, val analyzerId: String, val analyzerVersion: String,
    val unitKey: String, val status: String, val result: AnalyzerResult,
)

val json = Json { encodeDefaults = true }
val algs = listOf("AES/GCM/NoPadding", "AES/CBC/PKCS5Padding", "RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "SHA-256",
    "HmacSHA256", "EC", "SHA1withRSA", "PBKDF2WithHmacSHA256", "DESede/CBC/PKCS5Padding", "MD5")

fun finding(unit: Int, i: Int): Finding {
    val a = algs[(unit * 31 + i) % algs.size]
    return Finding(
        bomRef = "crypto/algorithm/${a.lowercase().replace('/', '-')}@u$unit-$i",
        ruleIds = listOf("WEAK-STATIC-IV", "QV-RSA").take(1 + i % 2),
        assetType = "algorithm", algorithm = a, keySize = if (i % 3 == 0) 2048 else null,
        mode = if ('/' in a) a.split('/')[1] else null, usage = "CALLED", confidence = "HIGH",
        location = Loc("classes${unit % 7 + 1}.dex", "Lcom/vendor/bank/feature$unit/Crypto$i;",
            "encrypt(Ljava/lang/String;[B)[B", i * 17),
        evidence = listOf("const-string v0, \"$a\"", "invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;"),
        owner = "vendor",
    )
}

// ---------------- atomic write ----------------
fun writeAtomic(dir: Path, name: String, bytes: ByteArray, fsync: Boolean) {
    val part = dir.resolve("$name.part")
    FileChannel.open(part, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE).use { ch ->
        val buf = java.nio.ByteBuffer.wrap(bytes)
        while (buf.hasRemaining()) ch.write(buf)
        if (fsync) ch.force(true)
    }
    Files.move(part, dir.resolve(name), StandardCopyOption.ATOMIC_MOVE)
}

// ---------------- child ----------------
// args: child <tmp> <files> <findingsPerFile> <fsync> <mode>    mode = spool | oom | spawn
fun child(a: List<String>) {
    println("READY"); System.out.flush()
    val tmp = Paths.get(a[0]); val files = a[1].toInt(); val per = a[2].toInt(); val fsync = a[3].toBoolean()
    when (a[4]) {
        "oom" -> { val keep = ArrayList<LongArray>(); while (true) keep.add(LongArray(1 shl 20)) }
        "spawn" -> {
            // child starts a grandchild java that sleeps; then itself sleeps (simulates a stuck analyzer)
            val java = ProcessHandle.current().info().command().get()
            val gc = ProcessBuilder(java, "-cp", System.getProperty("java.class.path"), "e12.MainKt", "sleep")
                .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start()
            println("GRANDCHILD ${gc.pid()}"); System.out.flush()
            Thread.sleep(600_000)
        }
        else -> {
            val spool = tmp.resolve("spool"); Files.createDirectories(spool)
            Files.writeString(spool.resolve("units.json"), (0 until files).joinToString(",", "[", "]") { "\"u$it\"" })
            var errors = 0
            val t0 = System.nanoTime()
            for (u in 0 until files) {
                val sf = SpoolFile(1, "dex", "0.1", "u$u", "OK", AnalyzerResult((0 until per).map { finding(u, it) }, emptyList()))
                val bytes = json.encodeToString(SpoolFile.serializer(), sf).toByteArray()
                try { writeAtomic(spool, "%06d-dex-%012x.json".format(u, u.toLong() * 2654435761L and 0xffffffffffffL), bytes, fsync) }
                catch (e: IOException) { errors++; System.err.println("SPOOLERR ${e.javaClass.simpleName}") }
            }
            println("SPOOLMS ${(System.nanoTime() - t0) / 1_000_000} ERR $errors"); System.out.flush()
        }
    }
}

// ---------------- parent ----------------
fun javaBin(): String = ProcessHandle.current().info().command().orElse(
    Paths.get(System.getProperty("java.home"), "bin", if (isWin) "java.exe" else "java").toString())
val isWin = System.getProperty("os.name").startsWith("Windows")

fun q(p: String) = "\"" + p.replace('\\', '/') + "\""

fun writeArgs(tmp: Path, xmx: String, childArgs: List<String>): Path {
    val f = tmp.resolve("child.args")
    val lines = listOf(
        "-Xmx$xmx", "-XX:+ExitOnOutOfMemoryError", "-XX:-HeapDumpOnOutOfMemoryError",
        "-XX:ErrorFile=${q(tmp.resolve("hs_err.log").toString())}",
        "-Dfile.encoding=UTF-8", "-Dstdout.encoding=UTF-8", "-Dstderr.encoding=UTF-8",
        "-Duser.language=en", "-Duser.country=", "-Duser.timezone=UTC",
        "-Djava.io.tmpdir=${q(tmp.resolve("jtmp").toString())}",
        "-cp", q(System.getProperty("java.class.path")), "e12.MainKt", "child",
    ) + childArgs.map { q(it) }
    Files.createDirectories(tmp.resolve("jtmp"))
    Files.write(f, lines)
    return f
}

data class Run(val firstLineMs: Double, val totalMs: Double, val spoolMs: Long, val childErr: Int,
               val loadMs: Long, val heapMb: Long, val parentErrs: List<String>, val exit: Int)

fun deleteTree(p: Path, errs: MutableList<String>) {
    if (!Files.exists(p)) return
    Files.walk(p).use { s -> s.sorted(Comparator.reverseOrder()).toList() }.forEach { f ->
        var ok = false
        for (i in 0 until 5) {
            try { Files.deleteIfExists(f); ok = true; break }
            catch (e: AccessDeniedException) { errs += "delete AccessDenied try $i"; Thread.sleep(50) }
            catch (e: IOException) { errs += "delete ${e.javaClass.simpleName}"; Thread.sleep(50) }
        }
        if (!ok) errs += "delete FAILED $f"
    }
}

fun loadSpool(spool: Path, errs: MutableList<String>): Pair<Long, Int> {
    val t0 = System.nanoTime()
    val all = ArrayList<Finding>()
    Files.list(spool).use { it.toList() }.filter { it.fileName.toString().endsWith(".json") && it.fileName.toString() != "units.json" }
        .sorted().forEach { f ->
            try { all += json.decodeFromString(SpoolFile.serializer(), Files.readString(f)).result.assets }
            catch (e: AccessDeniedException) { errs += "read AccessDenied" }
            catch (e: NoSuchFileException) { errs += "read NoSuchFile" }
        }
    // "post-process": merge by algorithm+location, sort, serialise once (like the writers)
    val merged = all.groupBy { it.algorithm + "|" + it.location.cls }.values.map { it.first() }
        .sortedWith(compareBy({ it.algorithm }, { it.location.file }, { it.location.cls }))
    val out = json.encodeToString(kotlinx.serialization.builtins.ListSerializer(Finding.serializer()), merged)
    val ms = (System.nanoTime() - t0) / 1_000_000
    lastLiveMb = usedHeapMb()                       // live set while findings + output are still referenced
    check(out.isNotEmpty() && all.isNotEmpty())
    return ms to all.size
}
var lastLiveMb = -1L

fun usedHeapMb(): Long { System.gc(); val m = ManagementFactory.getMemoryMXBean().heapMemoryUsage; return m.used shr 20 }
fun peakHeapMb(): Long = ManagementFactory.getMemoryPoolMXBeans().filter { it.type == java.lang.management.MemoryType.HEAP }
    .sumOf { it.peakUsage.used } shr 20

fun oneRun(base: Path, idx: Int, files: Int, per: Int, fsync: Boolean, load: Boolean): Run {
    val tmp = base.resolve("scan-$idx-${System.nanoTime()}"); Files.createDirectories(tmp)
    val errs = mutableListOf<String>()
    val args = writeArgs(tmp, "2g", listOf(tmp.toString(), "$files", "$per", "$fsync", "spool"))
    val t0 = System.nanoTime()
    val p = ProcessBuilder(javaBin(), "@" + args.toString()).redirectError(ProcessBuilder.Redirect.INHERIT).start()
    val r = p.inputStream.bufferedReader()
    var first = -1.0; var spoolMs = -1L; var childErr = -1
    while (true) {
        val line = r.readLine() ?: break
        if (first < 0) first = (System.nanoTime() - t0) / 1e6
        if (line.startsWith("SPOOLMS")) { val t = line.split(" "); spoolMs = t[1].toLong(); childErr = t[3].toInt() }
    }
    val exit = p.waitFor()
    val total = (System.nanoTime() - t0) / 1e6
    var loadMs = -1L
    if (load) loadMs = loadSpool(tmp.resolve("spool"), errs).first
    val heap = lastLiveMb
    deleteTree(tmp, errs)
    return Run(first, total, spoolMs, childErr, loadMs, heap, errs, exit)
}

fun pct(xs: List<Double>, p: Double): Double { val s = xs.sorted(); return s[((s.size - 1) * p).let { Math.round(it).toInt() }] }
fun stats(name: String, xs: List<Double>) = "| %s | %.0f | %.0f | %.0f |".format(name, pct(xs, 0.5), pct(xs, 0.9), xs.max())

fun bench(a: List<String>) {
    val base = Paths.get(a[0]); val runs = a[1].toInt(); val files = a[2].toInt(); val per = a[3].toInt()
    val fsync = a[4].toBoolean(); val load = a.getOrNull(5)?.toBoolean() ?: true
    Files.createDirectories(base)
    println("bench base=$base runs=$runs files=$files findingsPerFile=$per fsync=$fsync java=${System.getProperty("java.version")} os=${System.getProperty("os.name")} parentXmx=${Runtime.getRuntime().maxMemory() shr 20}MB")
    oneRun(base, -1, files, per, fsync, false) // warm-up (not counted)
    val rs = (0 until runs).map { oneRun(base, it, files, per, fsync, load) }
    println("| metric (ms) | median | p90 | max |"); println("|---|---|---|---|")
    println(stats("child start → first stdout line", rs.map { it.firstLineMs }))
    println(stats("child total (start → exit)", rs.map { it.totalMs }))
    println(stats("child spool write ($files files)", rs.map { it.spoolMs.toDouble() }))
    if (load) println(stats("parent load + merge + serialise", rs.map { it.loadMs.toDouble() }))
    println("exit codes: ${rs.map { it.exit }.toSet()}  child IO errors: ${rs.sumOf { it.childErr }}  parent errors: ${rs.flatMap { it.parentErrs }.groupingBy { it }.eachCount()}")
    println("parent live heap after load (MB, after GC, max of runs): ${rs.maxOf { it.heapMb }}  maxMemory=${Runtime.getRuntime().maxMemory() shr 20}MB")
    try { Files.deleteIfExists(base) } catch (_: IOException) {}
}

fun oom(a: List<String>) {
    val tmp = Files.createTempDirectory(Paths.get(a[0]).also { Files.createDirectories(it) }, "oom")
    val args = writeArgs(tmp, "64m", listOf(tmp.toString(), "0", "0", "false", "oom"))
    val p = ProcessBuilder(javaBin(), "@" + args.toString()).redirectErrorStream(true).start()
    val out = p.inputStream.bufferedReader().readLines()
    val code = p.waitFor()
    println("OOM java=${System.getProperty("java.version")} vendor=${System.getProperty("java.vendor")} os=${System.getProperty("os.name")} exit=$code")
    out.filter { it.isNotBlank() }.take(4).forEach { println("  child> $it") }
    println("  hs_err.log exists: ${Files.exists(tmp.resolve("hs_err.log"))}")
    deleteTree(tmp, mutableListOf())
}

fun ProcessHandle.tag() = "${pid()}:" + info().command().orElse("?").substringAfterLast('\\').substringAfterLast('/')

fun kill(a: List<String>) {
    val tmp = Files.createTempDirectory(Paths.get(a[0]).also { Files.createDirectories(it) }, "kill")
    val args = writeArgs(tmp, "256m", listOf(tmp.toString(), "0", "0", "false", "spawn"))
    val p = ProcessBuilder(javaBin(), "@" + args.toString()).redirectError(ProcessBuilder.Redirect.INHERIT).start()
    val r = p.inputStream.bufferedReader()
    r.readLine() // READY
    val gcPid = r.readLine().split(" ")[1].toLong()
    val gc = ProcessHandle.of(gcPid).get()
    val descBefore = p.descendants().map { it.tag() }.toList()
    println("KILL os=${System.getProperty("os.name")} java=${System.getProperty("java.version")} child=${p.pid()} grandchild=$gcPid descendants()=$descBefore")
    // A.5 order: snapshot descendants FIRST (after the child dies they are re-parented and unreachable), then destroy.
    val desc = p.descendants().toList()
    val t0 = System.nanoTime()
    p.destroy()
    val exited = p.waitFor(5, TimeUnit.SECONDS)
    println("  destroy(): child exited within 5 s = $exited, exit=${if (exited) p.exitValue() else "-"}, " +
            "after ${(System.nanoTime() - t0) / 1_000_000} ms; grandchild alive=${gc.isAlive}")
    if (!exited) p.destroyForcibly()
    desc.forEach { it.destroyForcibly() }
    Thread.sleep(500)
    println("  after destroyForcibly on snapshot: child alive=${p.isAlive} grandchild alive=${gc.isAlive}")
    // negative control: what if descendants() is called only after the child is gone?
    val p2 = ProcessBuilder(javaBin(), "@" + args.toString()).redirectError(ProcessBuilder.Redirect.INHERIT).start()
    val r2 = p2.inputStream.bufferedReader(); r2.readLine()
    val gc2 = ProcessHandle.of(r2.readLine().split(" ")[1].toLong()).get()
    p2.destroyForcibly(); p2.waitFor()
    val late = p2.descendants().toList()
    println("  control (descendants() after child died): grandchild=${gc2.pid()} found=${late.map { it.tag() }} grandchild alive=${gc2.isAlive}")
    gc2.destroyForcibly(); Thread.sleep(300)
    println("  control cleanup: grandchild alive=${gc2.isAlive}")
    deleteTree(tmp, mutableListOf())
}

fun heap(a: List<String>) {
    // Q4: parent with -Xmx512m loads a synthetic spool of N findings written by a child
    val base = Paths.get(a[0]); val files = a[1].toInt(); val per = a[2].toInt()
    Files.createDirectories(base)
    val tmp = base.resolve("heap-${System.nanoTime()}"); Files.createDirectories(tmp)
    val args = writeArgs(tmp, "2g", listOf(tmp.toString(), "$files", "$per", "false", "spool"))
    val p = ProcessBuilder(javaBin(), "@" + args.toString()).redirectError(ProcessBuilder.Redirect.INHERIT)
        .redirectOutput(ProcessBuilder.Redirect.DISCARD).start(); p.waitFor()
    val spoolBytes = Files.walk(tmp.resolve("spool")).use { s -> s.filter { Files.isRegularFile(it) }.mapToLong { Files.size(it) }.sum() }
    val errs = mutableListOf<String>()
    val (ms, n) = try { loadSpool(tmp.resolve("spool"), errs) } catch (e: OutOfMemoryError) { -1L to -1 }
    println("HEAP findings=${files * per} spoolMB=${spoolBytes shr 20} loaded=$n loadMs=$ms liveHeapMB=$lastLiveMb maxMemoryMB=${Runtime.getRuntime().maxMemory() shr 20} errs=$errs")
    deleteTree(tmp, mutableListOf())
}

fun main(args: Array<String>) {
    val a = args.drop(1)
    when (args.firstOrNull()) {
        "child" -> child(a)
        "sleep" -> Thread.sleep(600_000)
        "bench" -> bench(a)
        "oom" -> oom(a)
        "kill" -> kill(a)
        "heap" -> heap(a)
        else -> { System.err.println("usage: bench|oom|kill|heap ..."); exitProcess(2) }
    }
}
