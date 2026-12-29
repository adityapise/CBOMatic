package dev.cbomatic.analyzers.macho

import org.junit.jupiter.api.Assumptions.assumeTrue
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.zip.ZipInputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The three builds of our own test app (fixtures/ios), against the text that Apple's tools and `llvm-objdump` gave. */
class MachoFilesTest {
    private class Expected(
        val build: String, val binary: String, val names: Int, val slots: Int, val stubs: Int, val bl: Int, val b: Int,
        val calls: String, val loads: Int, val loadDigest: String,
    )

    private val expected = listOf(
        Expected("a", APP, 237, 274, 177, 561, 42, "4d52a357c2c6651d", 206, "309f8e267169206b"),
        Expected("b", APP, 224, 256, 165, 532, 37, "d8ad24669a506107", 195, "b7dead5f8171315e"),
        Expected("c", APP, 220, 252, 165, 555, 35, "6d27d610cd7ca961", 194, "845f765d600dc1e4"),
        Expected("a", KIT, 81, 82, 62, 132, 14, "d88164f58b3162a5", 42, "fa8fc84cc8620330"),
        Expected("b", KIT, 65, 65, 47, 104, 9, "74b0ab393f5d5aca", 34, "a8d0df002f9dc580"),
        Expected("c", KIT, 63, 63, 46, 95, 8, "62367fdf2ef18256", 33, "30600c6980d7e65a"),
    )

    /**
     * 31 slots of the app in build A are taken from `llvm-objdump --bind` instead: for later slots of the same symbol,
     * `dyld_info` prints the symbol that comes next. It gives constant strings a CryptoKit type as
     * their class; in builds B and C the same strings have the right one.
     */
    @Test
    fun `every import is the one that Apple's tool prints`() {
        for (e in expected) {
            val image = image(e.build, e.binary)
            assertTrue(image.importsComplete)
            val text = image.slots.joinToString("") { s ->
                assertEquals(0, s.addend)
                val library = if (s.import.ordinal == MachoImport.WEAK_LOOKUP) {
                    "<weak-def-coalesce>"
                } else {
                    assertNotNull(s.import.library).substringAfterLast('/').substringBefore('.')
                }
                "${s.address.toString(16)} $library ${s.import.name}${if (s.import.weak) " weak" else ""}\n"
            }
            assertEquals(resource("${e.build}-${e.binary.lowercase()}.txt").decodeToString(), text, "${e.build} ${e.binary}")
            assertEquals(e.names to e.slots, image.slots.distinctBy { it.import.name }.size to image.slots.size)
            assertEquals(image.imports.toSet(), image.slots.map { it.import }.toSet())
        }
    }

    @Test
    fun `stubs, calls and loads are those of llvm-objdump`() {
        for (e in expected) {
            val label = "${e.build} ${e.binary}"
            val code = assertNotNull(image(e.build, e.binary).code)
            assertTrue(code.complete, label)
            assertEquals(listOf(e.stubs, 0, 0), listOf(code.stubs.size, code.unresolvedStubs, code.unresolvedCalls), label)
            val kinds = MachoUseKind.entries.map { kind -> code.uses.count { it.kind == kind } }
            assertEquals(listOf(e.bl, e.b, e.loads), kinds, label)
            fun lines(calls: Boolean) = code.uses.filter { it.kind.isCall == calls }.map {
                "${it.address.toString(16)} ${if (it.kind == MachoUseKind.LOAD) "ldr" else it.kind.name.lowercase()} ${it.slot.import.name}\n"
            }
            assertEquals(e.calls, digest(lines(true)), label)
            assertEquals(e.loadDigest, digest(lines(false)), label)
        }
    }

    @Test
    fun `the calls are those of the answer key`() {
        for (build in listOf("a", "b", "c")) {
            val image = image(build, APP)
            val old = build == "a"
            // C01 to C11, and T03 as a jump. T01, T02 and T05 have no call; T04 has no import.
            val c = listOf(
                "BL 100004070 _CCCrypt", "BL 10000419c _CCCrypt", "BL 100004274 _CCCrypt", "BL 100004324 _CCCryptorCreate",
                "BL 10000442c _CCCryptorCreate", "BL 1000044dc _CC_MD5", "BL 100004548 _CC_SHA1", "BL 1000045cc _CCHmac",
                "BL 100004660 _CCKeyDerivationPBKDF",
                "BL ${if (old) "100004758" else "100004734"} _SecKeyCreateRandomKey",
                "BL ${if (old) "10000487c" else "100004834"} _SecKeyCreateRandomKey",
                "B ${if (old) "1000048f8" else "1000048b0"} _CC_SHA512",
            )
            val steps = setOf("_CCCryptorUpdate", "_CCCryptorFinal", "_CCCryptorRelease")
            assertEquals(c, calls(image).filter { it.contains(Regex(" _(CC|SecKey)")) && it.substringAfterLast(' ') !in steps }, build)
            assertTrue(image.imports.none { "CC_SHA224" in it.name })
            for ((row, names) in swift) for (name in names) {
                val import = image.imports.single { it.name.startsWith(name) }
                assertEquals(row in listOf("S07", "S08", "S09"), import.weak, row)
                assertTrue(calls(image).any { it.startsWith("BL ") && it.endsWith(" ${import.name}") }, "$build $row $name")
            }
            val kit = calls(image(build, KIT))
            val f01 = mapOf("a" to "4404", "b" to "440c", "c" to "44a8").getValue(build)
            val f02 = mapOf("a" to "46ac", "b" to "46b4", "c" to "4750").getValue(build)
            assertEquals(listOf("BL $f01 _CC_SHA384", "BL $f02 _CCCrypt"), kit.filter { " _CC" in it }, build)
            assertTrue(kit.any { "4HMACV18authenticationCode3for5using" in it } && kit.any { it.endsWith("6SHA384VMa") }, build)
        }
        // The addresses that RESULTS.md gives for build B.
        val b = calls(image("b", APP)).map { it.split(' ')[1] }.toSet()
        val s = "8218 8484 8678 86c0 875c 8930 8958 8ab8 8ce4 8da8 9164 9210 9278 9400 9438 9504 964c 96f4 974c"
        assertEquals(emptyList(), s.split(' ').filter { "10000$it" !in b })
        val kit = calls(image("b", KIT)).map { it.split(' ')[1] }
        assertTrue("4a50" in kit && "4a1c" in kit)
    }

    @Test
    fun `each call has the start of its function`() {
        for (e in expected) {
            val image = image(e.build, e.binary)
            val text = image.segments.flatMap { it.sections }.single { it.name == "__text" }
            for (use in assertNotNull(image.code).uses) {
                if (use.address in text.address until text.end) {
                    val start = assertNotNull(use.functionStart)
                    assertEquals(image.functions.last { it <= use.address }, start)
                } else {
                    assertNull(use.functionStart)
                }
            }
        }
    }

    @Test
    fun `platform, versions and encryption are read`() {
        val versions = mapOf("a" to (13 to 0x1a0500), "b" to (15 to 0x1a0500), "c" to (15 to 0x1b0100))
        for (e in expected) {
            val image = image(e.build, e.binary)
            val (minimum, sdk) = versions.getValue(e.build)
            assertEquals(listOf(MachoBuild(MachoBuild.IOS, minimum shl 16, sdk)), image.builds)
            assertNull(image.encrypted)
            assertEquals(if (e.binary == APP) 2 else 6, image.fileType)
        }
    }

    @Test
    fun `pointers and text are read by address`() {
        for (build in listOf("a", "b", "c")) {
            val image = image(build, APP)
            fun section(name: String) = image.segments.flatMap { it.sections }.first { it.name == name }
            // The list of Objective-C classes points to classes; the first field of a class is bound or an address.
            val list = section("__objc_classlist")
            val classes = (list.address until list.end step 8).map { image.pointer(it) }
            assertTrue(classes.isNotEmpty() && classes.all { it is MachoPointer.Address }, build)
            val selectors = section("__objc_selrefs")
            val names = (selectors.address until selectors.end step 8).map {
                image.cString((assertNotNull(image.pointer(it)) as MachoPointer.Address).address)
            }
            assertTrue("numberWithInt:" in names || "numberWithBool:" in names || "addSubview:" in names, "$names")
            assertTrue(names.none { it == null }, build)
            val slot = image.slots.first()
            assertEquals(MachoPointer.Import(slot), image.pointer(slot.address))
            // The magic of the file is no pointer, and nothing is before it.
            assertNull(image.pointer(image.segments.first { it.name == "__TEXT" }.address))
            assertNull(image.bytes(image.segments.first { it.name == "__TEXT" }.address - 1, 2))
        }
    }

    @Test
    fun `with cryptid 1 no code is read, and the imports still are`() {
        for (build in listOf("a", "b", "c")) {
            val bytes = binary(build, APP)
            val plain = MachoReader().read(bytes)
            // The command: cryptoff 0x4000, size, cryptid 0.
            val at = (32 until 4096 step 4).first { word(bytes, it) == 0x2c && word(bytes, it + 4) == 24 && word(bytes, it + 8) == 0x4000 }
            bytes[at + 16] = 1
            val hidden = 0x4000 until 0x4000 + word(bytes, at + 12)
            val file = MachoReader().read(bytes)
            assertEquals(listOf(MachoProblem.ENCRYPTED), file.problems)
            val image = assertNotNull(file.image)
            assertNull(image.code)
            assertTrue(image.importsComplete)
            assertEquals(assertNotNull(plain.image).slots, image.slots)
            // Other encrypted bytes change nothing: they are not read.
            for (i in hidden) bytes[i] = 0x5a
            assertEquals(file.render(), MachoReader().read(bytes).render())
            val text = image.segments.flatMap { it.sections }.single { it.name == "__text" }
            assertNull(image.bytes(text.address, 1))
            assertNull(image.cString(text.address))
        }
    }

    @Test
    fun `the budget of the test app is far from used, and one step less stops`() {
        for (e in expected) {
            val bytes = binary(e.build, e.binary)
            val file = MachoReader().read(bytes)
            assertTrue(file.steps < 200_000, "${file.steps}")
            assertEquals(file.render(), MachoReader(file.steps).read(bytes).render())
            val short = MachoReader(file.steps - 1).read(bytes)
            assertEquals(listOf(MachoProblem.BUDGET), short.problems)
            assertFalse(assertNotNull(assertNotNull(short.image).code).complete)
        }
    }

    /**
     * Public apps are not in the repository. With `CBOMATIC_IOS_PUBLIC` set to the folder that has `SideStore.ipa`, this
     * compares every call address with `llvm-objdump` of NDK 28.2 and prints the time, the memory and the steps.
     */
    @Test
    fun `a large public app`() {
        val ipa = System.getenv("CBOMATIC_IOS_PUBLIC")?.let { Path.of(it, "SideStore.ipa") }
        assumeTrue(ipa != null && Files.exists(ipa))
        for ((entry, bl, b, digest) in listOf(
            PublicFile("Payload/SideStore.app/SideStore", 169_238, 9_874, "baaa0a34ab173199"),
            PublicFile("Payload/SideStore.app/Frameworks/OpenSSL.framework/OpenSSL", 3_393, 78, "eb8a90f1626e1008"),
            PublicFile("Payload/SideStore.app/PlugIns/AltWidgetExtension.appex/AltWidgetExtension", 4_058, 543, "5d090bc6fc961176"),
        )) {
            val bytes = unzip(Files.readAllBytes(ipa!!), entry)
            val runtime = Runtime.getRuntime()
            System.gc()
            val before = runtime.totalMemory() - runtime.freeMemory()
            val start = System.nanoTime()
            val file = MachoReader().read(bytes)
            val millis = (System.nanoTime() - start) / 1_000_000
            System.gc()
            println("$entry: $millis ms, ${file.steps} steps, ${(runtime.totalMemory() - runtime.freeMemory() - before) / 1024} KiB kept, ${file.problems}")
            assertEquals(emptyList(), file.problems, entry)
            val image = assertNotNull(file.image)
            val code = assertNotNull(image.code)
            assertTrue(image.importsComplete && code.complete)
            if (entry.endsWith("/SideStore")) {
                assertEquals(listOf(4_148, 12_744, 2_364), listOf(image.slots.distinctBy { it.import.name }.size, image.slots.size, code.stubs.size))
            }
            val calls = code.uses.filter { it.kind.isCall }
            assertEquals(listOf(bl, b), listOf(calls.count { it.kind == MachoUseKind.BL }, calls.count { it.kind == MachoUseKind.B }), entry)
            assertEquals(digest, digest(calls.map { "${it.address.toString(16)} ${it.kind.name.lowercase()}\n" }), entry)
            assertTrue(millis < 5_000, "$millis ms")
        }
    }

    private data class PublicFile(val entry: String, val bl: Int, val b: Int, val digest: String)

    private fun calls(image: MachoImage): List<String> =
        assertNotNull(image.code).uses.filter { it.kind.isCall }.map { "${it.kind} ${it.address.toString(16)} ${it.slot.import.name}" }

    private fun image(build: String, binary: String): MachoImage {
        val file = MachoReader().read(binary(build, binary))
        assertEquals(emptyList(), file.problems, "$build $binary")
        assertEquals(listOf(MachoArch.ARM64 to true), file.slices.map { it.arch to it.analysed })
        return assertNotNull(file.image)
    }

    private fun digest(lines: List<String>): String =
        MessageDigest.getInstance("SHA-256").digest(lines.joinToString("").toByteArray()).joinToString("") { "%02x".format(it) }.take(16)

    private fun word(bytes: ByteArray, at: Int) = SliceBytes(bytes, 0, bytes.size).s32(at)

    internal companion object {
        const val APP = "CryptoProbe"
        const val KIT = "ProbeKit"

        /** The start of the imported names that each row of the answer key needs. */
        private val swift = mapOf(
            "S01" to listOf("_\$s9CryptoKit3AESO3GCMO4seal"),
            "S02" to listOf("_\$s9CryptoKit03ChaC4PolyO4seal"),
            "S03" to listOf("10PrivateKeyV20compactRepresentable", "10PrivateKeyV9signature3for", "9PublicKeyV16isValidSignature")
                .map { "_\$s9CryptoKit4P256O7SigningO$it" },
            "S04" to listOf("_\$s9CryptoKit10Curve25519O12KeyAgreementO07PrivateD0VAGycfC", "_\$s9CryptoKit10Curve25519O12KeyAgreementO07PrivateD0V016sharedSecret"),
            "S05" to listOf("_\$s9CryptoKit6SHA256VMa", "_\$s9CryptoKit12HashFunctionPxycfCTj", "_\$s9CryptoKit12HashFunctionP8finalize"),
            "S06" to listOf("_\$s9CryptoKit8InsecureO3MD5VMa"),
            "S07" to listOf("VAEyKcfC", "V11encapsulate", "V11decapsulate").mapIndexed { i, s -> "_\$s9CryptoKit8MLKEM768O${if (i == 1) "9Public" else "10Private"}Key$s" },
            "S08" to listOf("VAEyKcfC", "V9signature", "V16isValid").mapIndexed { i, s -> "_\$s9CryptoKit7MLDSA65O${if (i == 2) "9Public" else "10Private"}Key$s" },
            "S09" to listOf("V8generate", "V11encapsulate", "V11decapsulate").mapIndexed { i, s -> "_\$s9CryptoKit19XWingMLKEM768X25519O${if (i == 1) "9Public" else "10Private"}Key$s" },
        )

        fun binary(build: String, name: String): ByteArray =
            unzip(resource("$build.ipa"), "Payload/CryptoProbe.app/" + if (name == KIT) "Frameworks/ProbeKit.framework/ProbeKit" else name)

        private fun resource(name: String): ByteArray =
            assertNotNull(MachoFilesTest::class.java.getResourceAsStream("/macho/$name"), name).use { it.readBytes() }

        private fun unzip(zip: ByteArray, name: String): ByteArray = ZipInputStream(zip.inputStream()).use { z ->
            while (assertNotNull(z.nextEntry, name).name != name) continue
            z.readBytes()
        }
    }
}
