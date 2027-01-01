package dev.cbomatic.analyzers.material

import java.io.ByteArrayInputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.zip.GZIPInputStream
import kotlin.io.path.fileSize
import kotlin.io.path.invariantSeparatorsPathString
import kotlin.io.path.isRegularFile
import kotlin.io.path.readBytes
import kotlin.io.path.readLines
import kotlin.io.path.readText
import kotlin.io.path.relativeTo
import kotlin.streams.asSequence
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The checked-in real Hermes files are the ones `hermes.lock` names, and their dumps show what they are for. */
class HermesFixturesTest {
    private val lock = HermesFiles.root.resolve("hermes.lock").readLines().filterNot { it.startsWith("#") }

    @Test
    fun `every file is listed in the lock with its SHA-256`() {
        val listed = lock.filter { it.startsWith("file ") }.map { it.split(' ') }.associate { it[2] to it[1] }
        val present = Files.walk(HermesFiles.root).use { walk ->
            walk.asSequence().filter { it.isRegularFile() }
                .associate { it.relativeTo(HermesFiles.root).invariantSeparatorsPathString to sha256(it.readBytes()) }
        } - "hermes.lock"
        assertEquals(listed.toSortedMap(), present.toSortedMap())
    }

    @Test
    fun `the lock names each compiler and the options`() {
        for (version in HermesFiles.VERSIONS) {
            val line = lock.single { it.startsWith("compiler $version ") }
            assertTrue(Regex("""compiler \d+ package=\S+ release=\S+ sha256=[0-9a-f]{64}""").matches(line), line)
        }
        assertTrue("options compile -emit-binary -O -g0" in lock)
        assertTrue("options compile-O0 -emit-binary -O0 -g0" in lock)
        assertTrue("options dump -b -dump-bytecode" in lock)
    }

    @Test
    fun `each binary has the HBC magic and its version at offset 8`() {
        for (version in HermesFiles.VERSIONS) {
            for (name in HermesFiles.small(version) + "long") {
                val bytes = HermesFiles.binary(version, name)
                assertTrue(JsMaterial.isHbc(bytes), "$version/$name magic")
                val at8 = ByteBuffer.wrap(bytes, 8, 4).order(ByteOrder.LITTLE_ENDIAN).int
                assertEquals(version, at8, "$version/$name")
            }
        }
    }

    @Test
    fun `the dumps hold the expected opcodes`() {
        for (version in HermesFiles.VERSIONS) {
            fun expect(file: String, vararg opcodes: String) {
                val found = opcodes(version, file)
                assertTrue(found.containsAll(opcodes.toList()), "$version/$file: missing ${opcodes.toSet() - found}")
            }
            expect("crypto", "TryGetById", "GetByIdShort", "LoadConstString", "LoadParam", "Call4", "CreateClosure")
            expect("crypto-O0", "Mov", "LoadFromEnvironment", "StoreToEnvironment", if (version == 96) "Call" else "Call4") // 96 without -O: the generic Call
            expect("decoy", "GetByIdShort", "LoadConstString", "Call2")
            expect("metro", "NewArray", "Call2", "Call4", if (version == 96) "GetByVal" else "GetByIndex")
            expect("flow", "JmpTrue", "CreateClosure", "Catch", "LoadFromEnvironment")
            expect("mid", "GetByIdShort", "GetById")
            expect("interop", "Call2", "Call3", "GetByIdShort", "GetByVal", "CreateClosure", "LoadFromEnvironment")
            expect("libs", "Construct", "SelectObject", if (version == 96) "CreateThis" else "CreateThisForNew")
            expect("join", "JmpTrue", "Jmp", if (version == 96) "SwitchImm" else "UIntSwitchImm")
            // What the dataflow has to handle.
            expect("values", "PutByVal${if (version == 96) "" else "Loose"}", "Catch", "Add", "LoadFromEnvironment")
            expect("values-O0", "StoreToEnvironment", "Catch")
            for (file in listOf("traps", "traps-O0")) expect(file, "StoreToEnvironment", "LoadFromEnvironment", "JmpFalse")
            if (version != 96) expect("classes", "CreateBaseClass", "CreateDerivedClass", "CreateThisForSuper")
            expect("switch", "CreateGenerator", "CreateRegExp", "LoadConstBigInt", "LoadConstDouble", "LoadConstInt")
            expect("switch", if (version == 96) "SaveGenerator" else "StringSwitchImm")
            expect("long.extract", "GetByIdLong")
            // 98 and 99 build object literals and set properties with other opcodes than 96.
            if (version == 96) {
                expect("crypto", "NewObject", "PutNewOwnByIdShort", "PutById")
            } else {
                expect("crypto", "NewObjectWithBuffer", "PutOwnBySlotIdx", "PutByIdLoose")
                expect("long.extract", "LoadConstStringLongIndex")
            }
        }
    }

    @Test
    fun `flow has a UTF-16 string and long has over 65535 strings`() {
        for (version in HermesFiles.VERSIONS) {
            assertTrue("[UTF-16, " in dump(version, "flow"), "$version flow")
            val count = Regex("String count: (\\d+)").find(dump(version, "long.extract"))!!.groupValues[1].toInt()
            assertTrue(count > 65_535, "$version long: $count")
        }
    }

    @Test
    fun `sources are short and the files are small`() {
        val files = Files.walk(HermesFiles.root).use { walk -> walk.asSequence().filter { it.isRegularFile() }.toList() }
        files.filter { it.parent.fileName.toString() == "src" }.forEach { assertTrue(it.readLines().size <= 40, "$it") }
        val (long, small) = files.partition { it.fileName.toString() == "long.hbc.gz" }
        assertTrue(small.sumOf { it.fileSize() } <= 800 * 1024, "small files: ${small.sumOf { it.fileSize() }}")
        assertTrue(long.sumOf { it.fileSize() } <= 1536 * 1024, "long: ${long.sumOf { it.fileSize() }}")
    }

    private fun dump(version: Int, name: String): String =
        HermesFiles.root.resolve("dump/$version/$name.txt").readText(Charsets.ISO_8859_1)

    private fun opcodes(version: Int, name: String): Set<String> =
        Regex("(?m)^ +([A-Z][A-Za-z0-9]+) ").findAll(dump(version, name)).map { it.groupValues[1] }.toSet()

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}

/** `src/test/resources/hbc` (its README says how the files are built). */
internal object HermesFiles {
    val VERSIONS = listOf(96, 98, 99)
    private val SMALL = listOf("crypto", "decoy", "flow", "interop", "join", "libs", "metro", "metro2", "metroinline", "metrotraps", "mid", "switch", "traps", "values")
    private val UNOPTIMISED = listOf("crypto", "interop", "join", "libs", "metro", "metro2", "metrotraps", "traps", "values")

    /** The files of [version], without `long`. `classes` is for 98 and 99: the 96 compiler rejects `class`. */
    fun small(version: Int): List<String> {
        val classes = if (version == 96) emptyList() else listOf("classes")
        return SMALL + classes + (UNOPTIMISED + classes).map { "$it-O0" }
    }
    val root: Path = Path.of("src", "test", "resources", "hbc")

    fun binary(version: Int, name: String): ByteArray {
        if (name != "long") return root.resolve("bin/$version/$name.hbc").readBytes()
        val packed = root.resolve("bin/$version/long.hbc.gz").readBytes()
        return GZIPInputStream(ByteArrayInputStream(packed)).use { it.readBytes() }
    }
}
