package dev.cbomatic.analyzers.jvm

import com.android.tools.r8.ByteDataView
import com.android.tools.r8.CompilationMode
import com.android.tools.r8.D8
import com.android.tools.r8.D8Command
import com.android.tools.r8.Diagnostic
import com.android.tools.r8.DiagnosticsHandler
import com.android.tools.r8.DexIndexedConsumer
import com.android.tools.r8.origin.Origin
import java.util.concurrent.AbstractExecutorService
import java.util.concurrent.ExecutorService
import java.util.concurrent.TimeUnit

/**
 * Turns the class files of a library into DEX in memory with D8 (DESIGN Appendix D "AAR and JAR input"), one jar at a
 * time, so that a bad jar cannot take the others with it. D8 only compiles; it runs no input code. No desugaring, no
 * shrinking, debug mode (the least rewriting D8 offers), no library classes, and no file is read or written.
 *
 * D8 runs on one thread of its own with a large stack. Whatever it throws there, a [StackOverflowError] or an
 * [OutOfMemoryError] included, ends as a failed class or jar, never as an exception of [convert]. (The scan child runs
 * with `-XX:+ExitOnOutOfMemoryError`, so there an out-of-memory ends the child, as everywhere in a scan.)
 * [convert] throws only [InterruptedException]. It has no time limit: the scan's own timeout applies.
 *
 * When D8 fails, the classes its error origins name are always dropped. The rest is compiled again as a whole at most
 * [maxRetries] times per jar; after that, and whenever D8 names no class, it is halved by bytes and each half is
 * converted on its own, into its own DEX files. A single class that fails without a name is refused. Without
 * desugaring a half needs no other class as classpath, but its DEX can differ from that of the unsplit jar: a call to
 * an inherited `Object` method may name another owner. A jar gets at most [MAX_RUNS] runs, and D8 is given at most
 * [MAX_INPUT_FACTOR] times its bytes; what is left then is not analysed.
 */
public class JvmToDex internal constructor(
    private val minApi: Int,
    private val maxRetries: Int,
    private val maxRuns: Int = MAX_RUNS,
    private val maxInputFactor: Int = MAX_INPUT_FACTOR,
    /** The call of D8; a test puts an [OutOfMemoryError] here. */
    private val d8: (D8Command, ExecutorService) -> Unit,
) {
    public constructor(minApi: Int, maxRetries: Int, maxRuns: Int = MAX_RUNS, maxInputFactor: Int = MAX_INPUT_FACTOR) :
        this(minApi, maxRetries, maxRuns, maxInputFactor, { command, executor -> D8.run(command, executor) })

    public companion object {
        /** [ConvertedJar.problem]: [MAX_RUNS] runs were not enough. */
        public const val RUNS: String = "D8-RUN-LIMIT"

        /** [ConvertedJar.problem]: the next run would give D8 over [MAX_INPUT_FACTOR] times the jar's bytes. */
        public const val BYTES: String = "D8-BYTE-LIMIT"

        /** [ConvertedJar.problem]: not enough memory. */
        public const val MEMORY: String = "D8-OUT-OF-MEMORY"

        public const val MAX_WARNINGS: Int = 100
        public const val MAX_RUNS: Int = 64
        public const val MAX_INPUT_FACTOR: Int = 8

        /** Java 21, the newest class files r8 8.2.47 reads. It names one newer class per run, so they never reach it. */
        internal const val MAX_MAJOR: Int = 65
        private const val MAX_MESSAGE = 500
        private const val STACK_BYTES = 32L * 1024 * 1024
        private const val SUFFIX = ".class"
    }

    init {
        require(minApi >= 1 && maxRetries >= 0) { "minApi $minApi, maxRetries $maxRetries" }
    }

    private class Input(val ref: ClassRef, val bytes: ByteArray, val type: String)

    /** The order of [classes] does not matter: equal input gives equal output. */
    public fun convert(classes: List<ClassFile>): JvmDex {
        val jars = mutableListOf<ConvertedJar>()
        val converted = sortedMapOf<String, ClassRef>()
        val failed = mutableListOf<FailedClass>()
        val warnings = mutableListOf<D8Warning>()
        val taken = HashSet<String>()
        val order = compareBy<ClassFile> { it.container }.thenBy { it.name }
        for ((container, files) in classes.sortedWith(order).groupBy { it.container }) {
            val inputs = mutableListOf<Input>()
            for (f in files) {
                val name = ClassFileName.read(f.bytes)
                val ref = ClassRef(f.container, f.name)
                val failure = when {
                    name == null -> ClassFailure.NOT_A_CLASS
                    f.name != name + SUFFIX -> ClassFailure.NAME_MISMATCH
                    !taken.add(name) -> ClassFailure.DUPLICATE
                    ClassFileName.major(f.bytes) > MAX_MAJOR -> ClassFailure.TOO_NEW
                    else -> null
                }
                if (failure == null) inputs += Input(ref, f.bytes, "L$name;") else failed += FailedClass(ref, failure)
            }
            val bytes = files.sumOf { it.bytes.size.toLong() }
            jars += jar(container, inputs, bytes, converted, failed, warnings)
        }
        val byPlace = compareBy<FailedClass> { it.ref.container }.thenBy { it.ref.name }.thenBy { it.reason }
        val byText = compareBy<D8Warning> { it.container }.thenBy { it.name.orEmpty() }.thenBy { it.message }
        return JvmDex(jars, converted, failed.sortedWith(byPlace), warnings.distinct().sortedWith(byText).take(MAX_WARNINGS))
    }

    private fun jar(
        container: String,
        inputs: List<Input>,
        bytes: Long,
        converted: MutableMap<String, ClassRef>,
        failed: MutableList<FailedClass>,
        warnings: MutableList<D8Warning>,
    ): ConvertedJar {
        // Breadth first: large parts without a bad class are converted before the limits are reached.
        val queue = ArrayDeque<List<Input>>()
        if (inputs.isNotEmpty()) queue += inputs
        val converts = mutableListOf<Pair<String, List<ByteArray>>>() // first entry name of a part to its DEX files
        var analysed = 0L
        var given = 0L
        var runs = 0
        var retries = 0
        var problem: String? = null
        while (queue.isNotEmpty()) {
            val part = queue.first()
            val size = part.sumOf { it.bytes.size.toLong() }
            problem = when {
                runs == maxRuns -> RUNS
                given + size > maxInputFactor * bytes -> BYTES
                else -> null
            }
            if (problem != null) break
            runs++
            given += size
            val run = compile(part)
            if (run.outOfMemory) {
                problem = MEMORY // no retry, not even of the other parts
                break
            }
            queue.removeFirst()
            when {
                run.ok -> {
                    for (input in part) {
                        if (input.type in run.types) {
                            converted[input.type] = input.ref
                            analysed += input.bytes.size
                        } else {
                            failed += FailedClass(input.ref, ClassFailure.REJECTED) // D8 left it out without an error
                        }
                    }
                    run.warnings.forEach { (index, message) -> warnings += D8Warning(container, index?.let { part[it].ref.name }, message) }
                    converts += part.first().ref.name to run.dex
                }
                run.blamed.isNotEmpty() -> {
                    part.filterIndexed { i, _ -> i in run.blamed }.forEach { failed += FailedClass(it.ref, ClassFailure.REJECTED) }
                    val rest = part.filterIndexed { i, _ -> i !in run.blamed }
                    when {
                        rest.isEmpty() -> {}
                        retries < maxRetries -> {
                            retries++
                            queue.addFirst(rest)
                        }
                        else -> queue += halves(rest)
                    }
                }
                part.size == 1 -> failed += FailedClass(part.single().ref, ClassFailure.REJECTED)
                else -> queue += halves(part)
            }
        }
        queue.flatten().forEach { failed += FailedClass(it.ref, ClassFailure.JAR_NOT_ANALYSED) }
        val dex = converts.sortedBy { it.first }.flatMap { it.second }
            .mapIndexed { i, data -> DexFile(if (i == 0) "classes.dex" else "classes${i + 1}.dex", data) }
        return ConvertedJar(container, dex, bytes, analysed, problem)
    }

    /** [part] cut in two by bytes, neither empty; a single class stays as it is. */
    private fun halves(part: List<Input>): List<List<Input>> {
        if (part.size == 1) return listOf(part)
        val size = part.sumOf { it.bytes.size.toLong() }
        var cut = 1
        var sum = part[0].bytes.size.toLong()
        while (cut < part.size - 1 && (sum + part[cut].bytes.size) * 2 <= size) sum += part[cut++].bytes.size
        return listOf(part.subList(0, cut), part.subList(cut, part.size))
    }

    /** One D8 run. [blamed] and the warning keys are indexes into the inputs. */
    private class Run : DiagnosticsHandler, DexIndexedConsumer {
        var ok = false
        var outOfMemory = false
        val blamed = HashSet<Int>()
        val types = HashSet<String>()
        val warnings = mutableListOf<Pair<Int?, String>>()
        private val files = sortedMapOf<Int, ByteArray>()
        val dex: List<ByteArray> get() = files.values.toList()

        // Not calling the default methods keeps D8 off the console.
        override fun error(error: Diagnostic) {
            index(error.origin)?.let { blamed += it }
        }

        override fun warning(warning: Diagnostic) {
            if (warnings.size < MAX_WARNINGS) warnings += index(warning.origin) to warning.diagnosticMessage.take(MAX_MESSAGE)
        }

        override fun info(info: Diagnostic) {}

        override fun accept(fileIndex: Int, data: ByteDataView, descriptors: MutableSet<String>, handler: DiagnosticsHandler) {
            files[fileIndex] = data.copyByteData()
            types += descriptors
        }

        override fun finished(handler: DiagnosticsHandler) {}

        private fun index(origin: Origin): Int? = generateSequence(origin) { it.parent() }.filterIsInstance<EntryOrigin>().firstOrNull()?.index
    }

    private class EntryOrigin(val index: Int, private val name: String) : Origin(root()) {
        override fun part(): String = name
    }

    /** Runs D8's tasks at once on the calling thread: one thread, and nothing fails anywhere else. */
    private class SameThread : AbstractExecutorService() {
        private var down = false
        override fun execute(command: Runnable): Unit = command.run()
        override fun shutdown() {
            down = true
        }

        override fun shutdownNow(): MutableList<Runnable> = mutableListOf<Runnable>().also { shutdown() }
        override fun isShutdown(): Boolean = down
        override fun isTerminated(): Boolean = down
        override fun awaitTermination(timeout: Long, unit: TimeUnit): Boolean = true
    }

    private fun compile(inputs: List<Input>): Run {
        val run = Run()
        var thrown: Throwable? = null
        val task = Runnable {
            try {
                val command = D8Command.builder(run)
                    .setMode(CompilationMode.DEBUG)
                    .setMinApiLevel(minApi)
                    .setDisableDesugaring(true)
                    .setProgramConsumer(run)
                inputs.forEachIndexed { i, input -> command.addClassProgramData(input.bytes, EntryOrigin(i, input.ref.name)) }
                d8(command.build(), SameThread())
                run.ok = true
            } catch (t: Throwable) { // D8 runs on strangers' bytes and may throw anything
                thrown = t
            }
        }
        val thread = Thread(null, task, "cbomatic-d8", STACK_BYTES).apply { isDaemon = true }
        thread.start()
        try {
            thread.join()
        } catch (e: InterruptedException) {
            thread.interrupt()
            throw e
        }
        if (generateSequence(thrown) { it.cause }.take(16).any { it is OutOfMemoryError }) run.outOfMemory = true
        return run
    }
}
