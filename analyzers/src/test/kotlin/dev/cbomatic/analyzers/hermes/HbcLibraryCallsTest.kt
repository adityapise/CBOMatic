package dev.cbomatic.analyzers.hermes

import dev.cbomatic.analyzers.coverage.CoverageTestSupport
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.fixtures.android.FakeContext
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.nio.file.Files
import java.nio.file.Path
import java.util.TreeMap
import kotlin.io.path.readBytes
import kotlin.io.path.readLines
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * [HbcLibraries] on the real crypto-js, node-forge and jsencrypt (board item H07). The bundles hold the libraries and are
 * not in the repository: `src/test/resources/js-libraries/prove.py` makes them, and says what the calls are. This is
 * skipped without them.
 */
class HbcLibraryCallsTest {
    private val folder = Path.of(System.getenv("CBOMATIC_JS_LIBRARIES") ?: "src/test/resources/tmp-try")

    private class Call(val function: Int, val fact: HbcFact.Call)

    private class Bundle(path: Path) {
        val file = HbcFile.read(path.readBytes())
        val calls = ArrayList<Call>()
        val candidates = HbcCandidates(HbcCallRules.WANTED)
        val modules: HbcModules = HbcModules.read(file, visitor = { facts ->
            assertEquals(null, facts.error)
            candidates.see(facts)
            for (function in facts.functions) facts.facts.filterIsInstance<HbcFact.Call>().mapTo(calls) { Call(function, it) }
        })

        init {
            assertEquals(null, modules.error)
        }

        fun marker(call: HbcFact.Call): String? = call.arguments.orEmpty().filterIsInstance<HbcValue.Text>()
            .map { file.strings[it.string].text() }.lastOrNull { MARKER.matches(it) }
    }

    private class Entry(val path: String, val isSmall: Boolean, val requires: List<String>, val prints: String) {
        /** `jsencrypt-3.2.1/bin/a.js` is `jsencrypt/bin/a.js` of 3.2.1. */
        val plain = path.replace(IN_PATH, "/").substringBefore('@')
        val version = IN_PATH.find(path)?.groupValues?.get(1).orEmpty()

        /** Two entries with one number are the same file, and require the same ones. */
        var number = 0
    }

    /**
     * `library-files.txt` from the bundles that have nothing but the files of one library, and from what the real Metro made:
     * Babel changes some files, so that these are there once more, with the build after an `@`.
     */
    private fun libraryFiles(): String {
        val names = Files.list(folder).use { s -> s.map { it.fileName.toString() }.toList() }
            .filter { it.startsWith("library-files-") && "new" !in it || REAL.matches(it) }.sortedWith(compareBy({ REAL.matches(it) }, { it }))
        val entries = LinkedHashMap<String, Entry>()
        for (name in names) {
            val paths = lines(name)
            val bundles = VERSIONS.map { Bundle(folder.resolve("$it/${name.removeSuffix(".txt")}.hbc")) }
            val first = bundles.first()
            val build = name.substringAfter("app-", "").removeSuffix(".txt").substringBefore('_')
            fun key(path: String) = if (build.isEmpty() || IN_PATH !in path) path else "$path@$build"
            for ((id, path) in paths.withIndex()) {
                if (build.isNotEmpty() && IN_PATH !in path) continue
                val own = first.modules.strings(id).map { first.file.strings[it].text() }.toSet() - COMMON
                val prints = bundles.joinToString(" ") { "${it.file.version}:${it.modules.codePrint(id)!!.toULong().toString(16)}" }
                entries[key(path)] = Entry(key(path), own.size < 12, first.modules.dependencies(id)!!.map { key(paths[it]) }, prints)
            }
        }
        var count = 0
        while (true) {
            val numbers = HashMap<List<Any>, Int>()
            val next = entries.values.map { e -> numbers.getOrPut(listOf(e.number, e.plain, e.prints, e.requires.map { entries.getValue(it).number })) { numbers.size + 1 } }
            entries.values.forEachIndexed { i, e -> e.number = next[i] }
            if (numbers.size == count) break
            count = numbers.size
        }
        val groups = entries.values.groupBy { it.number }.mapValues { (_, all) -> all.sortedWith(compareBy({ it.version }, { it.path })) }
        fun first(path: String) = groups.getValue(entries.getValue(path).number).first().path
        return HEAD + groups.values.sortedBy { it.first().path }.joinToString("") { all ->
            val e = all.first()
            "${e.path} | ${all.map { it.version }.distinct().joinToString(" ")} | ${names(e.plain)} | ${if (e.isSmall) "small" else "large"} | " +
                "${e.requires.joinToString(" ") { first(it) }} | ${e.prints}\n"
        }
    }

    private fun notes(bundle: Path, known: List<HbcLibraryFile>): List<String> {
        val apk = CoverageTestSupport.apk(mapOf("assets/index.android.bundle" to bundle.readBytes()))
        val context = FakeContext(knowledge = CoverageTestSupport.knowledge, materialBytesPerEntry = 128L shl 20)
        return context.run(HermesAnalyzer(known, HbcModules.ALL_QUESTION_STEPS), apk).flatMap { it.coverageSignals }
            .filter { it.code == HermesAnalyzer.NOT_FOLLOWED }.map { it.detail }
    }

    /**
     * What the report says about each marked call of a bundle: a finding at the place of the call, or that it is one of those
     * the note counts. `new JSEncrypt` and setting its key say nothing by themselves: they count with a finding on the same
     * object. Null: nothing.
     */
    private fun report(path: Path, bundle: Bundle, known: List<HbcLibraryFile>): Map<String, String?> {
        val apk = CoverageTestSupport.apk(mapOf("assets/index.android.bundle" to path.readBytes()))
        val context = FakeContext(knowledge = CoverageTestSupport.knowledge, materialBytesPerEntry = 128L shl 20)
        val results = context.run(HermesAnalyzer(known, HbcModules.ALL_QUESTION_STEPS), apk)
        val findings = results.flatMap { it.findings }.filterIsInstance<AlgorithmUse>().associate { use ->
            use.loc.offset!! to "${use.sinkApi}: ${(use.rawAlgorithm as? ArgValue.Const)?.v} ${use.confidence}"
        }
        // The places behind the numbers of the note, from the same code: the numbers must be the same.
        val libraries = HbcLibraries(bundle.file, bundle.modules, known)
        HbcCallRules(bundle.file, libraries, "").run(bundle.candidates.found, bundle.candidates.bare, bundle.candidates.isBareLeft)
        val places = libraries.places
        val counts = libraries.notFollowed.map { (library, count) -> "$count use${if (count == 1) "" else "s"} of $library in" }
        val notes = results.flatMap { it.coverageSignals }.filter { it.code == HermesAnalyzer.NOT_FOLLOWED }.map { it.detail }
        assertEquals(counts, notes.map { it.substringBefore(" the React Native code") }, "$path")
        fun finding(call: Call) = findings[bundle.file.functions[call.function].offset.toLong() + call.fact.offset]
        fun made(call: Call) = if (call.fact.kind == HbcCallKind.CONSTRUCT) call.fact.offset else ((call.fact.callee as? HbcValue.Path)?.base as? HbcValue.Result)?.offset
        val rest = places.filter { place -> bundle.calls.none { it.function == place.function && it.fact.offset == place.index && bundle.marker(it.fact) != null } }
            .associate { "other place in the note: ${it.by} ${it.index} of a function in module ${bundle.modules.owner(it.function)}, function ${it.function}" to "note" }
        return rest + bundle.calls.filter { bundle.marker(it.fact) != null }.associate { call ->
            val marker = bundle.marker(call.fact)!!
            val name = marker.substringAfterLast('|')
            val isPart = marker.contains("|jsencrypt|") && (name == "new JSEncrypt" || name == "setPublicKey")
            val same = if (!isPart) null else bundle.calls.filter { it.function == call.function && made(it) == made(call) }.firstNotNullOfOrNull(::finding)
            marker to when {
                finding(call) != null -> "finding ${finding(call)}"
                HbcLibraries.Place(call.function, HbcBody.HeldBy.CALL, call.fact.offset) in places -> "note"
                same != null -> "same object as finding $same"
                else -> null
            }
        }
    }

    /** Board item H07: no call into a known library is missing in silence. */
    @Test
    fun `each marked call in the real Metro bundles is a finding or in the note`() {
        assumeTrue(Files.isDirectory(folder), "no bundles, see js-libraries/README.md")
        val silent = ArrayList<String>()
        val tables = TreeMap<String, String>()
        for (version in VERSIONS) for (path in Files.list(folder.resolve("$version")).use { s -> s.sorted().toList() }) {
            val name = path.fileName.toString().removeSuffix(".hbc")
            if (!name.startsWith("app-metro-")) continue
            val found = report(path, Bundle(path), HbcLibraryFile.bundled)
            assertEquals(24, found.keys.count { MARKER.matches(it) }, name)
            // jsencrypt 3.2.1 has no named export: these throw.
            found.filter { it.value == null && !(name.endsWith("_3.2.1") && it.key.take(3) in NOT_IN_321) }.mapTo(silent) { "$version $name ${it.key}" }
            tables["$name $version"] = found.toSortedMap().entries.joinToString("") { "  ${it.key} -> ${it.value}\n" }
        }
        val text = tables.entries.joinToString("") { "${it.key}\n${it.value}" }
        folder.resolve("report.txt").writeText(text)
        println(text.substringAfter("app-metro-default_4.2.0_1.4.0_3.5.4 96\n").substringBefore("app-metro-"))
        assertEquals(emptyList(), silent)
    }

    /**
     * Board item H09: the same builds with a list that has no file as the real Metro writes it. This imitates a build with
     * another preset, which we do not know. Nothing may be wrong, and every call is a finding or its library is in a note.
     */
    @Test
    fun `with a build that is not known nothing is wrong and nothing is silent`() {
        assumeTrue(Files.isDirectory(folder), "no bundles, see js-libraries/README.md")
        val unknown = HbcLibraryFile.bundled.filterNot { '@' in it.path }
        assertTrue(unknown.size < HbcLibraryFile.bundled.size)
        val out = StringBuilder()
        var bundles = 0
        var allWrong = 0
        var allSilent = 0
        for (version in VERSIONS) {
            val sum = TreeMap<String, Int>()
            for (path in Files.list(folder.resolve("$version")).use { s -> s.sorted().toList() }) {
                val name = path.fileName.toString().removeSuffix(".hbc")
                if (!name.startsWith("app-metro-")) continue
                bundles++
                val bundle = Bundle(path)
                val known = scan(path, HbcLibraryFile.bundled).first
                val (findings, notes) = scan(path, unknown)
                val libraries = HbcLibraries(bundle.file, bundle.modules, unknown)
                fun offset(call: Call) = bundle.file.functions[call.function].offset.toLong() + call.fact.offset
                fun made(call: Call) = if (call.fact.kind == HbcCallKind.CONSTRUCT) call.fact.offset else ((call.fact.callee as? HbcValue.Path)?.base as? HbcValue.Result)?.offset
                val counts = TreeMap<String, Int>()
                var marked = 0
                // A finding that the known build does not make, or makes with another algorithm, is wrong.
                var wrong = findings.count { known[it.key] != it.value }
                for (call in bundle.calls) {
                    val marker = bundle.marker(call.fact) ?: continue
                    marked++
                    val library = marker.split('|')[1]
                    val got = libraries.name(call.function, call.fact.callee)?.let { (of, names) ->
                        "$of|" + (if (of == "jsencrypt") names.drop(1) else names).joinToString(".").ifEmpty { "new JSEncrypt" }
                    }
                    val isPart = library == "jsencrypt" && (marker.endsWith("|new JSEncrypt") || marker.endsWith("|setPublicKey"))
                    val word = when {
                        offset(call) in findings || isPart && bundle.calls.any { it.function == call.function && made(it) == made(call) && offset(it) in findings } -> "finding"
                        name.endsWith("_3.2.1") && marker.take(3) in NOT_IN_321 -> "not there"
                        notes.any { library in it } -> "noted"
                        else -> "silent"
                    }
                    if (got != null && got != marker.substringAfter('|') && word != "not there") wrong++
                    counts.merge(word, 1, Int::plus)
                }
                assertEquals(24, marked, name)
                out.append("$name $version $counts wrong $wrong\n")
                counts.forEach { (word, count) -> sum.merge(word, count, Int::plus) }
                sum.merge("wrong", wrong, Int::plus)
                allWrong += wrong
                allSilent += counts["silent"] ?: 0
            }
            out.append("sum $version $sum\n")
        }
        folder.resolve("unknown.txt").writeText(out.toString())
        println(out)
        assertEquals(54, bundles)
        assertEquals(0 to 0, allWrong to allSilent, out.toString())
    }

    /** The findings by their place, and the details of the notes about calls that are not followed. */
    private fun scan(path: Path, known: List<HbcLibraryFile>): Pair<Map<Long, String>, List<String>> {
        val apk = CoverageTestSupport.apk(mapOf("assets/index.android.bundle" to path.readBytes()))
        val context = FakeContext(knowledge = CoverageTestSupport.knowledge, materialBytesPerEntry = 128L shl 20)
        val results = context.run(HermesAnalyzer(known, HbcModules.ALL_QUESTION_STEPS), apk)
        val findings = results.flatMap { it.findings }.filterIsInstance<AlgorithmUse>()
            .associate { it.loc.offset!! to "${it.sinkApi}: ${(it.rawAlgorithm as? ArgValue.Const)?.v}" }
        val notes = results.flatMap { it.coverageSignals }.filter { it.code == HermesAnalyzer.NOT_FOLLOWED }.map { it.detail }
        return findings to notes
    }

    private fun names(path: String): String = when {
        path in WHOLE -> "."
        path.startsWith("jsencrypt") && "/bin/" in path -> "JSEncrypt"
        path.startsWith("crypto-js/") -> CRYPTO_JS[path.substringAfter('/')] ?: "-"
        else -> "-"
    }

    private fun lines(name: String) = folder.resolve(name).readLines().filter { it.isNotEmpty() }

    @Test
    fun `calls into the real libraries`() {
        assumeTrue(Files.isDirectory(folder), "no bundles, see js-libraries/README.md")
        val text = libraryFiles()
        folder.resolve("library-files-new.txt").writeText(text)
        val known = HbcLibraryFile.read(text)
        val out = StringBuilder()
        var wrong = 0
        val silent = ArrayList<String>()
        for (group in known.groupBy { it.prints }.values.filter { it.size > 1 }) out.append("SAME CODE ${group.map { it.path }}\n")
        for (version in VERSIONS) for (path in Files.list(folder.resolve("$version")).use { s -> s.sorted().toList() }) {
            val name = path.fileName.toString().removeSuffix(".hbc")
            if (!name.startsWith("app-")) continue
            val bundle = Bundle(path)
            val libraries = HbcLibraries(bundle.file, bundle.modules, known)
            val truth = lines("$name.txt")
            fun isSame(path: String, file: HbcLibraryFile) =
                path.replace(IN_PATH, "/") == file.path.replace(IN_PATH, "/").substringBefore('@') && IN_PATH.find(path)?.groupValues?.get(1).orEmpty() in file.versions + ""
            for ((id, file) in libraries.files) if (!isSame(truth[id], file)) wrong++.also { out.append("WRONG FILE ${truth[id]} is ${file.path}\n") }
            val missed = truth.withIndex().filter { (id, path) -> IN_PATH in path && id !in libraries.files }.map { it.value }
            val lines = TreeMap<String, String>()
            val counts = TreeMap<String, Int>()
            for (call in bundle.calls) {
                val marker = bundle.marker(call.fact) ?: continue
                val found = libraries.name(call.function, call.fact.callee)
                val got = found?.let { (library, names) ->
                    val rest = if (library == "jsencrypt") names.drop(1) else names
                    "$library|" + rest.joinToString(".").ifEmpty { "new JSEncrypt" }
                }
                val word = when {
                    // jsencrypt 3.2.1 is `module.exports = JSEncrypt`: `require('jsencrypt').JSEncrypt` is undefined, and this throws.
                    name.startsWith("app-metro-") && name.endsWith("_3.2.1") && marker.take(3) in NOT_IN_321 && got != marker.substringAfter('|') -> "not there"
                    marker.startsWith("T") && got == marker.substringAfter('|') -> "found"
                    got != null -> "WRONG".also { wrong++ }
                    marker.startsWith("T") -> "missed"
                    else -> "refused"
                }
                counts.merge(word, 1, Int::plus)
                if (word != "found") {
                    val origin = bundle.modules.origin(call.function, call.fact.callee, used = true)
                    lines.merge(marker, "  $word $marker ${(origin as? HbcOrigin.Unknown)?.reason ?: ""} $got") { a, b -> "$a\n$b" }
                }
            }
            out.append("$name $version $counts, not followed ${libraries.notFollowed}, unknown files $missed\n")
            bundle.modules.unknownHelpers.forEach { out.append("  unknown helper $it\n") }
            // Nothing is left out in silence.
            if ((counts["missed"] ?: 0) > 0 && notes(path, known).isEmpty()) {
                silent += "$version $name"
                out.append("  NO NOTE\n")
            }
            lines.values.forEach { out.append(it).append('\n') }
        }
        out.append("wrong $wrong\n")
        folder.resolve("out.txt").writeText(out.toString())
        assertEquals(0, wrong)
        assertEquals(emptyList(), silent)
        // The real Metro: every marked call.
        assertEquals(emptyList(), out.lines().filter { it.startsWith("app-metro-") && "{found=24}" !in it && "{found=21, not there=3}" !in it })
        assertEquals(HbcLibraryFile::class.java.getResource("/cbomatic/hermes/library-files.txt")?.readText(), text)
    }

    private companion object {
        val VERSIONS = listOf(96, 98, 99)
        val IN_PATH = Regex("-(\\d+\\.\\d+\\.\\d+)/")
        val NOT_IN_321 = setOf("T44", "T51", "T52")
        val MARKER = Regex("[TN]\\d\\d\\|.*")
        val REAL = Regex("app-metro-(default|plain).*\\.txt")
        val HEAD = """
            # The files of crypto-js, node-forge and jsencrypt, as HbcLibraryFile reads them.
            # Written by HbcLibraryCallsTest from what src/test/resources/js-libraries/prove.py compiles; holds no code of them.
            # A path with @ is a file as the real Metro 0.81.5 with React Native 0.76.9's Babel preset writes it, with inline requires
            # (metro-default) or without (metro-plain). All others are the files as they are in the package.
            # path | versions | names | small or large | required files | bytecode version:number of the code
            
        """.trimIndent()

        /** Says nothing about the library. */
        val COMMON = setOf("", "exports", "undefined", "object", "function", "string", "number", "default", "__esModule", "prototype")
        val WHOLE = setOf(
            "crypto-js/index.js", "crypto-js/core.js", "crypto-js/x64-core.js", "crypto-js/crypto-js.js",
            "node-forge/lib/forge.js", "node-forge/lib/index.js", "node-forge/dist/forge.min.js", "node-forge/dist/forge.all.min.js",
            "jsencrypt/lib/index.js", "jsencrypt/lib/JSEncrypt.js",
        )

        /** What the files of crypto-js export that is not the whole library: `return CryptoJS.AES;`. */
        val CRYPTO_JS: Map<String, String> = (
            "aes=AES tripledes=TripleDES rc4=RC4 rabbit=Rabbit rabbit-legacy=RabbitLegacy blowfish=Blowfish md5=MD5 sha1=SHA1 " +
                "sha224=SHA224 sha256=SHA256 sha384=SHA384 sha512=SHA512 sha3=SHA3 ripemd160=RIPEMD160 pbkdf2=PBKDF2 evpkdf=EvpKDF " +
                "hmac-md5=HmacMD5 hmac-sha1=HmacSHA1 hmac-sha224=HmacSHA224 hmac-sha256=HmacSHA256 hmac-sha384=HmacSHA384 " +
                "hmac-sha512=HmacSHA512 hmac-sha3=HmacSHA3 hmac-ripemd160=HmacRIPEMD160 enc-utf8=enc.Utf8 enc-hex=enc.Hex " +
                "enc-latin1=enc.Latin1 enc-utf16=enc.Utf16 enc-base64=enc.Base64 enc-base64url=enc.Base64url format-hex=format.Hex " +
                "format-openssl=format.OpenSSL lib-typedarrays=lib.WordArray mode-cfb=mode.CFB mode-ctr=mode.CTR mode-ecb=mode.ECB " +
                "mode-ofb=mode.OFB mode-ctr-gladman=mode.CTRGladman pad-ansix923=pad.Ansix923 pad-iso10126=pad.Iso10126 " +
                "pad-iso97971=pad.Iso97971 pad-nopadding=pad.NoPadding pad-pkcs7=pad.Pkcs7 pad-zeropadding=pad.ZeroPadding"
            ).split(' ').associate { it.substringBefore('=') + ".js" to it.substringAfter('=') }
    }
}
