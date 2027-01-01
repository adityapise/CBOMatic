package dev.cbomatic.analyzers.hermes

import org.junit.jupiter.api.Assertions.assertTimeoutPreemptively
import java.nio.file.Path
import java.time.Duration
import java.util.zip.GZIPInputStream
import kotlin.io.path.exists
import kotlin.io.path.inputStream
import kotlin.io.path.readBytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** [HbcLibraries] on a small library of our own in the form of crypto-js: `js-libraries/own`, compiled by `prove.py`. */
class HbcLibrariesTest {
    private class Bundle(version: Int, name: String) {
        val file = HbcFile.read(bytes(version, name))
        private val calls = ArrayList<Pair<Int, HbcFact.Call>>()
        private val exports = HashMap<String, Int>()
        val modules = HbcModules.read(file, visitor = { facts ->
            for (fact in facts.facts) {
                val written = (fact as? HbcFact.PropertyWrite)?.value as? HbcValue.Closure
                if (written != null) (fact.key as? HbcKey.Name)?.let { exports[it.text] = written.function }
                if (fact is HbcFact.Call) facts.functions.mapTo(calls) { it to fact }
            }
        })

        fun has(export: String) = export in exports

        fun name(libraries: HbcLibraries, export: String): HbcLibraryName? {
            val function = exports.getValue(export)
            return libraries.name(function, calls.last { it.first == function }.second.callee)
        }

        /** What the last call of the function exported as [export] calls. */
        fun call(libraries: HbcLibraries, export: String): String? =
            name(libraries, export)?.let { "${it.library}|${it.names.joinToString(".")}" }

        fun nameAll(libraries: HbcLibraries): Int = calls.count { (function, call) -> libraries.name(function, call.callee) != null }

        fun known(vararg without: String): List<HbcLibraryFile> = FILES.filterNot { it.first in without }.map { (path, id, names) ->
            val requires = modules.dependencies(id)!!.map { other -> FILES.single { it.second == other }.first }
            HbcLibraryFile(path, names, isSmall = false, requires, mapOf(file.version to modules.codePrint(id)!!))
        }
    }

    private fun each(check: (Bundle, Bundle) -> Unit) {
        for (version in listOf(96, 98, 99)) check(Bundle(version, "library"), Bundle(version, "library2"))
    }

    @Test
    fun `calls into the library are named`() = each { clean, _ ->
        val libraries = HbcLibraries(clean.file, clean.modules, clean.known())
        assertEquals(setOf(0, 1, 2, 3, 4), libraries.files.keys)
        assertEquals("crypto-js|AES.encrypt", clean.call(libraries, "aes"))
        assertEquals("crypto-js|DES.encrypt", clean.call(libraries, "des"))
        assertEquals("crypto-js|AES.decrypt", clean.call(libraries, "one"))
        assertEquals("jsencrypt|JSEncrypt.encrypt", clean.call(libraries, "rsa"))
    }

    @Test
    fun `uses that are not followed are counted`() = each { clean, _ ->
        val libraries = HbcLibraries(clean.file, clean.modules, clean.known())
        // `import * as`, and the object that is given to another function.
        assertEquals(null, clean.call(libraries, "all"))
        assertEquals(mapOf("crypto-js" to 1, "jsencrypt" to 1), libraries.notFollowed)
    }

    @Test
    fun `a method that another module replaces is not the library's`() = each { clean, patched ->
        val libraries = HbcLibraries(patched.file, patched.modules, clean.known())
        assertEquals(setOf(0, 1, 2, 3, 4), libraries.files.keys)
        assertEquals("crypto-js|AES.encrypt", patched.call(libraries, "aes"))
        assertEquals(null, patched.call(libraries, "des"))
    }

    /** The two wrong answers of the try: `des.js` is of a version that is not known, and the app writes to it. */
    @Test
    fun `a method that is replaced through a file that is not known is not the library's`() = each { clean, patched ->
        val libraries = HbcLibraries(patched.file, patched.modules, clean.known("crypto-js/des.js", "crypto-js/index.js"))
        assertEquals(setOf(0, 1, 4), libraries.files.keys)
        assertEquals(null, patched.call(libraries, "des"))
    }

    @Test
    fun `what a file that is not known defines is not the library's`() = each { clean, _ ->
        val libraries = HbcLibraries(clean.file, clean.modules, clean.known("crypto-js/des.js", "crypto-js/index.js"))
        assertEquals(null, clean.call(libraries, "des"))
        assertEquals("crypto-js|AES.encrypt", clean.call(libraries, "aes"))
    }

    @Test
    fun `a file counts only if it requires the same files`() = each { clean, _ ->
        // The entry of aes.js says that it requires des.js: aes.js is dropped, and index.js, which requires it.
        val known = clean.known().map {
            if (it.path != "crypto-js/aes.js") it else HbcLibraryFile(it.path, it.names, it.isSmall, listOf("crypto-js/des.js"), it.prints)
        }
        assertEquals(setOf(0, 2, 4), HbcLibraries(clean.file, clean.modules, known).files.keys)
    }

    @Test
    fun `a small file counts only beside a larger one`() = each { clean, _ ->
        fun files(vararg small: String) = HbcLibraries(clean.file, clean.modules, clean.known().map {
            HbcLibraryFile(it.path, it.names, it.path in small, it.requires, it.prints)
        }).files.keys
        assertEquals(setOf(0, 1, 2, 3, 4), files("crypto-js/core.js"))
        assertEquals(setOf(0, 1, 2, 3), files("jsencrypt/rsa.js"))
    }

    @Test
    fun `over the limit of all questions nothing is named`() = each { clean, _ ->
        val modules = HbcModules.read(clean.file, questionSteps = 10)
        val libraries = HbcLibraries(clean.file, modules, clean.known())
        assertEquals(null, clean.call(libraries, "aes"))
    }

    @Test
    fun `the list of library files can be read`() {
        val files = HbcLibraryFile.bundled
        assertEquals(files.size, files.map { it.path }.toSet().size)
        assertEquals(setOf("crypto-js", "node-forge", "jsencrypt"), files.filter { it.names != null }.map { it.library }.toSet())
        for (file in files) {
            assertEquals(setOf(96, 98, 99), file.prints.keys, file.path)
            for (path in file.requires) assertNotNull(files.find { it.path == path }, "$path of ${file.path}")
        }
        assertTrue(HbcLibraries(Bundle(96, "library").file, Bundle(96, "library").modules).files.isEmpty())
    }

    /** `js-libraries/own/attacks.js`: what the app changes is not the library's any more, by whatever way it changes it. */
    @Test
    fun `a changed method is not named`() {
        val wrong = ArrayList<String>()
        for (version in listOf(96, 98, 99)) for (name in ATTACKS) {
            val bundle = Bundle(version, "attack-$name")
            val libraries = HbcLibraries(bundle.file, bundle.modules, bundle.known())
            assertEquals(setOf(0, 1, 2, 3, 4), libraries.files.keys)
            if (bundle.has("probe")) bundle.call(libraries, "probe")?.let { wrong += "$version $name: $it" }
            if (bundle.has("other") && bundle.call(libraries, "other") == null) wrong += "$version $name: the other call is lost"
        }
        assertEquals(emptyList(), wrong)
    }

    @Test
    fun `a library value that a function gets is less certain, and is counted`() {
        for (version in listOf(96, 98, 99)) {
            val bundle = Bundle(version, "attack-handed-on")
            val libraries = HbcLibraries(bundle.file, bundle.modules, bundle.known())
            val given = assertNotNull(bundle.name(libraries, "probe"))
            assertEquals(listOf("AES", "encrypt"), given.names)
            assertTrue(libraries.isHandedOn(given))
            assertFalse(libraries.isHandedOn(assertNotNull(bundle.name(libraries, "other"))))
            assertEquals(mapOf("crypto-js" to 1), libraries.notFollowed)
        }
    }

    /** 20,000 each of `new JSEncrypt`, calls, writes to the library and to an unknown object, and required modules. */
    @Test
    fun `a large bundle takes time in proportion to its size`() {
        val bundle = Bundle(96, "big")
        assertTimeoutPreemptively(Duration.ofSeconds(20)) {
            val start = System.nanoTime()
            val libraries = HbcLibraries(bundle.file, bundle.modules, bundle.known())
            val named = bundle.nameAll(libraries)
            println("big bundle: $named calls named in ${(System.nanoTime() - start) / 1_000_000} ms, ${libraries.notFollowed}")
            assertTrue(named > 60_000, "$named")
        }
    }

    private companion object {
        val ATTACKS = listOf(
            "prototype", "instance", "instance-assign", "parameter", "assign", "define-property", "define-properties", "set-prototype",
            "reflect-set", "reflect-define", "own-class", "own-import",
        )

        fun bytes(version: Int, name: String): ByteArray {
            val folder = Path.of("src/test/resources/js-libraries/own")
            val packed = folder.resolve("$version-$name.hbc.gz")
            return if (packed.exists()) GZIPInputStream(packed.inputStream()).use { it.readBytes() } else folder.resolve("$version-$name.hbc").readBytes()
        }

        val FILES = listOf(
            Triple("crypto-js/core.js", 0, emptyList()),
            Triple("crypto-js/aes.js", 1, listOf("AES")),
            Triple("crypto-js/des.js", 2, listOf("DES")),
            Triple("crypto-js/index.js", 3, emptyList()),
            Triple("jsencrypt/rsa.js", 4, emptyList<String>()),
        )
    }
}
