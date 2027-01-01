package dev.cbomatic.analyzers.hermes

import dev.cbomatic.analyzers.coverage.CoverageTestSupport
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.SecretKeyFound
import dev.cbomatic.fixtures.android.FakeContext
import org.junit.jupiter.api.Assertions.assertTimeoutPreemptively
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.function.ThrowingSupplier
import java.nio.file.Path
import java.time.Duration
import java.util.zip.GZIPInputStream
import kotlin.io.path.exists
import kotlin.io.path.inputStream
import kotlin.io.path.readBytes
import kotlin.io.path.readLines
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * What [HermesAnalyzer] reports for each function of `js-libraries/app/rules.js`; the expected lines are written by hand from
 * the sources of the libraries. The bundles in `own/` hold small libraries with the names of the real ones.
 */
class HbcCallRulesTest {
    /** The findings in each function of the modules [apps], as `library.export`. */
    private fun findings(analyzer: HermesAnalyzer, bytes: ByteArray, apps: Map<Int, String>): Map<String, List<String>> {
        val file = HbcFile.read(bytes)
        val exports = ArrayList<Pair<String, Int>>()
        val modules = HbcModules.read(file, visitor = { facts ->
            for (fact in facts.facts) {
                val closure = (fact as? HbcFact.PropertyWrite)?.value as? HbcValue.Closure ?: continue
                (fact.key as? HbcKey.Name)?.let { exports += it.text to closure.function }
            }
        })
        val names = exports.filter { modules.owner(it.second) in apps }.associate { (name, function) -> function to "${apps[modules.owner(function)]}.$name" }
        val context = FakeContext(knowledge = CoverageTestSupport.knowledge, materialBytesPerEntry = 128L shl 20)
        val found = context.run(analyzer, CoverageTestSupport.apk(mapOf(BUNDLE to bytes.copyOf()))).flatMap { it.findings }
        assertFalse("correct horse" in found.toString() || "0123456789abcdef" in found.toString(), "a key as text")
        val lines = names.values.associateWithTo(java.util.TreeMap()) { ArrayList<String>() }
        for (finding in found) {
            assertEquals(OwnerHint.ScriptBundle(BUNDLE), finding.componentHint)
            val offset = finding.loc.offset!!
            val function = names.keys.singleOrNull { val f = file.functions[it]; offset in f.offset.toLong() until f.offset.toLong() + f.size }
            // Release bytecode has no line numbers: the place names the function (H08b).
            val index = file.functions.indices.single { val f = file.functions[it]; offset in f.offset.toLong() until f.offset.toLong() + f.size }
            val symbol = finding.loc.symbol.orEmpty()
            assertTrue(symbol == "function $index" || symbol.endsWith(" (function $index)"), symbol)
            lines.getOrPut(names[function] ?: "elsewhere") { ArrayList() } += line(finding)
        }
        return lines
    }

    private fun line(finding: RawFinding): String = when (finding) {
        is AlgorithmUse -> buildList {
            add(finding.sinkApi)
            add((finding.rawAlgorithm as? ArgValue.Const)?.v ?: "?")
            finding.params.forEach { (key, value) -> add("$key=${(value as ArgValue.Const).v}") }
            addAll(finding.flags.map { it.name })
            if (finding.confidence.name != "HIGH") add(finding.confidence.name)
        }.joinToString(" ")
        is SecretKeyFound -> "KEY ${finding.sinkApi} ${finding.algorithm} ${finding.secret.length} ${finding.secret.entropy}"
        else -> finding.toString()
    }

    private fun assertSame(expected: Map<String, List<String>>, found: Map<String, List<String>>, name: String) {
        val wrong = (expected.keys + found.keys).sorted().filter { expected[it] != found[it] }
        assertEquals("", wrong.joinToString("\n") { "$name $it\n  expected ${expected[it]}\n  found    ${found[it]}" })
    }

    /** A function name is the file's text: cut, and nothing in it that a reader of places takes for a class. */
    @Test
    fun `the place of a finding names the function and its number`() {
        assertEquals("lockCard (function 412)", HbcCallRules.placeName("lockCard", 412))
        assertEquals("function 412", HbcCallRules.placeName("", 412))
        val long = HbcCallRules.placeName("=\u202e\u0000" + "a".repeat(100_000), 7)
        assertEquals("=\u202e\u0000" + "a".repeat(HbcCallRules.MAX_NAME - 3) + " (function 7)", long)
        assertEquals("Lcom/google/x?->go (function 1)", HbcCallRules.placeName("Lcom/google/x;->go", 1))
        // Never half a surrogate pair.
        val paired = HbcCallRules.placeName("a".repeat(HbcCallRules.MAX_NAME - 1) + "\ud83d\ude00", 2)
        assertEquals("a".repeat(HbcCallRules.MAX_NAME - 1) + " (function 2)", paired)
    }

    @Test
    fun `calls into the libraries give what the call shows`() {
        for (version in listOf(96, 98, 99)) {
            val bytes = Path.of("src/test/resources/js-libraries/own/$version-rules.hbc").readBytes()
            val modules = HbcModules.read(HbcFile.read(bytes))
            val known = listOf("crypto-js" to "4.2.0", "node-forge" to "1.4.0", "jsencrypt" to "3.5.4").mapIndexed { id, (library, of) ->
                HbcLibraryFile("$library/small.js", emptyList(), false, emptyList(), mapOf(version to modules.codePrint(id)!!), listOf(of))
            }
            val apps = mapOf(3 to "crypto-js", 4 to "node-forge", 5 to "jsencrypt", 6 to "import", 7 to "imports", 8 to "bare")
            val analyzer = HermesAnalyzer(known, HbcModules.ALL_QUESTION_STEPS)
            assertSame(EXPECTED, findings(analyzer, bytes, apps), "$version")
            assertEquals(NOTES, notes(analyzer, bytes), "$version")
        }
    }

    /** The text of each HERMES-NOT-FOLLOWED. */
    private fun notes(analyzer: HermesAnalyzer, bytes: ByteArray): List<String> {
        val context = FakeContext(knowledge = CoverageTestSupport.knowledge, materialBytesPerEntry = 128L shl 20)
        return context.run(analyzer, CoverageTestSupport.apk(mapOf(BUNDLE to bytes.copyOf()))).flatMap { it.coverageSignals }
            .filter { it.code == "HERMES-NOT-FOLLOWED" }.map { it.detail }
    }

    /** The analyzer that knows the small library of `own/library.js`, which is in [bytes]. */
    private fun small(version: Int, bytes: ByteArray): HermesAnalyzer {
        val modules = HbcModules.read(HbcFile.read(bytes))
        val files = listOf("crypto-js/core.js", "crypto-js/aes.js", "crypto-js/des.js", "crypto-js/index.js", "jsencrypt/rsa.js")
        val names = listOf(emptyList(), listOf("AES"), listOf("DES"), emptyList(), emptyList<String>())
        val known = files.mapIndexed { id, path ->
            HbcLibraryFile(path, names[id], false, modules.dependencies(id)!!.map { files[it] }, mapOf(version to modules.codePrint(id)!!))
        }
        return HermesAnalyzer(known, HbcModules.ALL_QUESTION_STEPS)
    }

    /** `own/uses.js`: what is not followed is counted, and what is followed is not. */
    @Test
    fun `a library that is stored, chosen or returned is in a note`() {
        fun note(count: Int, library: String) = (if (count == 1) "1 use" else "$count uses") +
            " of $library in the React Native code could not be followed. Algorithms used there can be missing from this list."
        val des = "other" to listOf("CryptoJS.DES.encrypt DES functions=encrypt mode=CBC padding=Pkcs7Padding")
        val aes = "seal" to listOf("CryptoJS.AES.encrypt AES functions=encrypt mode=CBC padding=Pkcs7Padding")
        fun medium(of: Pair<String, List<String>>) = of.first to of.second.map { "$it MEDIUM" }
        val expected = mapOf(
            // The whole library is handed on.
            "stored-this" to (mapOf(medium(des)) to listOf(note(1, "crypto-js"))),
            "variable-object" to (mapOf(des) to listOf(note(1, "crypto-js"))),
            "written-twice" to (mapOf(des) to listOf(note(1, "crypto-js"))),
            "either" to (mapOf(des) to listOf(note(1, "crypto-js"))),
            "exported" to (mapOf(des, aes) to emptyList()),
            "exported-object" to (mapOf(aes) to emptyList()),
            "exported-spread" to (mapOf(des) to listOf(note(1, "crypto-js"))),
            "exported-getter" to (mapOf(des) to listOf(note(1, "crypto-js"))),
            "by-name" to (mapOf(medium(des)) to listOf(note(1, "crypto-js"))),
            "object-by-name" to (mapOf(des) to listOf(note(1, "crypto-js"))),
            "no-rule" to (mapOf(des) to listOf(note(1, "crypto-js"), note(1, "jsencrypt"))),
        )
        val wrong = ArrayList<String>()
        for (version in listOf(96, 98, 99)) for ((name, answer) in expected) {
            val bytes = Path.of("src/test/resources/js-libraries/own/$version-use-$name.hbc").readBytes()
            val analyzer = small(version, bytes)
            val found = findings(analyzer, bytes, mapOf(5 to "app", 6 to "app")).filterValues { it.isNotEmpty() }.mapKeys { it.key.removePrefix("app.") }
            val notes = notes(analyzer, bytes)
            if (found != answer.first || notes != answer.second) wrong += "$version $name\n  $found\n  $notes"
        }
        assertEquals("", wrong.joinToString("\n"))
    }

    /** `own/attacks.js`: a call that the app may have changed gives no finding, but a note. */
    @Test
    fun `a call that is left out is in a note`() {
        val folder = Path.of("src/test/resources/js-libraries/own")
        val bundles = java.nio.file.Files.list(folder).use { s -> s.map { it.fileName.toString() }.filter { "-attack-" in it && "own-class" !in it && "unknown-build" !in it }.sorted().toList() }
        assertTrue(bundles.size > 30)
        val wrong = ArrayList<String>()
        for (name in bundles) {
            val bytes = folder.resolve(name).readBytes()
            val version = name.substringBefore('-').toInt()
            val modules = HbcModules.read(HbcFile.read(bytes))
            val analyzer = small(version, bytes)
            val probes = findings(analyzer, bytes, modules.modules.filter { it > 4 }.associateWith { "app" }).filterKeys { it == "app.probe" }
            if (probes.values.any { lines -> lines.any { "MEDIUM" !in it } }) wrong += "$name $probes"
            if (probes.isNotEmpty() && notes(analyzer, bytes).isEmpty()) wrong += "$name has no note"
        }
        assertEquals(emptyList(), wrong)
    }

    /** `96-big.hbc` has 40,000 calls in two functions; they are counted for each function that shares the code. */
    @Test
    fun `above the limit of calls the rest is counted and named`() {
        val bytes = GZIPInputStream(Path.of("src/test/resources/js-libraries/own/96-big.hbc.gz").inputStream()).use { it.readBytes() }
        val modules = HbcModules.read(HbcFile.read(bytes))
        val files = listOf("crypto-js/core.js", "crypto-js/aes.js", "crypto-js/des.js", "crypto-js/index.js", "jsencrypt/rsa.js")
        val names = listOf(emptyList(), listOf("AES"), listOf("DES"), emptyList(), emptyList<String>())
        val known = files.mapIndexed { id, path ->
            HbcLibraryFile(path, names[id], false, modules.dependencies(id)!!.map { files[it] }, mapOf(96 to modules.codePrint(id)!!))
        }
        val context = FakeContext(knowledge = CoverageTestSupport.knowledge, materialBytesPerEntry = 128L shl 20)
        val apk = CoverageTestSupport.apk(mapOf(BUNDLE to bytes))
        val results = assertTimeoutPreemptively(Duration.ofSeconds(60), ThrowingSupplier { context.run(HermesAnalyzer(known, HbcModules.ALL_QUESTION_STEPS), apk) })
        assertTrue(results.sumOf { it.findings.size } in 1..HbcCandidates.MAX)
        val note = results.flatMap { it.coverageSignals }.single { it.code == "HERMES-PARTLY-READ" }.detail
        assertTrue("20001 calls that may go to a crypto library were left out" in note, note)
    }

    @Test
    fun `a million calls keep no more than the limit`() {
        val file = HbcFile.read(Path.of("src/test/resources/js-libraries/own/96-rules.hbc").readBytes())
        val candidates = HbcCandidates(HbcCallRules.WANTED)
        var facts: HbcFunctionFacts? = null
        HbcDataflow(file).read { if (facts == null && HbcCandidates(HbcCallRules.WANTED).run { see(it); found.isNotEmpty() }) facts = it }
        val one = HbcCandidates(HbcCallRules.WANTED).run { see(facts!!); found.size }
        repeat(1_000_000) { candidates.see(facts!!) }
        assertEquals(HbcCandidates.MAX, candidates.found.size)
        assertEquals(1_000_000L * one - HbcCandidates.MAX, candidates.left.toLong())
    }

    /** The prints in [HbcImportHelpers] are those of the helper of Babel 7.26.10, and only of that. */
    @Test
    fun `import helpers are known by all their code`() {
        for (version in listOf(96, 98, 99)) {
            val file = HbcFile.read(Path.of("src/test/resources/js-libraries/own/$version-rules.hbc").readBytes())
            assertEquals(emptySet<String>(), HbcModules.read(file).unknownHelpers)
            val other = HbcFile.read(Path.of("src/test/resources/js-libraries/own/$version-attack-own-import.hbc").readBytes())
            assertEquals(1, HbcModules.read(other).unknownHelpers.size)
        }
    }

    /** The same calls with the real libraries, which are not in the repository (`js-libraries/README.md`). */
    @Test
    fun `calls into the real libraries give what the call shows`() {
        val folder = Path.of(System.getenv("CBOMATIC_JS_LIBRARIES") ?: "src/test/resources/tmp-try")
        assumeTrue(folder.resolve("app-rules.txt").exists(), "no bundles, see js-libraries/README.md")
        val apps = folder.resolve("app-rules.txt").readLines().withIndex().filter { it.value.startsWith("app/rules-") }
            .associate { it.index to it.value.removePrefix("app/rules-").removeSuffix(".js") }
        for (version in listOf(96, 98, 99)) {
            assertSame(EXPECTED, findings(HermesAnalyzer(), folder.resolve("$version/app-rules.hbc").readBytes(), apps), "real $version")
        }
    }

    private companion object {
        const val BUNDLE = "assets/index.android.bundle"
        const val CBC = "mode=CBC padding=Pkcs7Padding"
        const val AES = "CryptoJS.AES.encrypt AES functions=encrypt"
        const val TEXT_KEY = "KEY CryptoJS.AES.encrypt AES 13 LOW"
        const val RSA = "forge.pki.rsa.generateKeyPair RSA"

        /**
         * crypto-js: `sha3` twice, the bare `derive`, `mode.ECB` in `changedOptions` and `pad.NoPadding` in `spread`. node-forge: `digest`. jsencrypt: in
         * `pairAny`, `pairGiven` and `pairWritten` a key of an unknown size may be made, and the second hands the object on.
         */
        val NOTES = listOf("5 uses of crypto-js", "4 uses of jsencrypt", "1 use of node-forge")
            .map { "$it in the React Native code could not be followed. Algorithms used there can be missing from this list." }

        val EXPECTED: Map<String, List<String>> = mapOf(
            "crypto-js" to mapOf(
                "plain" to listOf("$AES $CBC"),
                "passphrase" to listOf("$AES keySize=256 $CBC PASSPHRASE_MD5_KDF", TEXT_KEY),
                "passphraseKdf" to listOf("$AES $CBC", TEXT_KEY),
                "passphraseHasher" to listOf("CryptoJS.AES.decrypt AES functions=decrypt keySize=256 $CBC", "KEY CryptoJS.AES.decrypt AES 13 LOW"),
                "passphraseIv" to listOf("$AES keySize=256 $CBC PASSPHRASE_MD5_KDF", TEXT_KEY),
                "passphraseOptions" to listOf(AES, TEXT_KEY),
                "maybeText" to listOf("$AES $CBC"),
                "des" to listOf(
                    "CryptoJS.TripleDES.encrypt DESede functions=encrypt keySize=168 $CBC PASSPHRASE_MD5_KDF",
                    "KEY CryptoJS.TripleDES.encrypt DESede 13 LOW",
                ),
                "rc4" to listOf("CryptoJS.RC4.encrypt RC4 functions=encrypt keySize=256 PASSPHRASE_MD5_KDF", "KEY CryptoJS.RC4.encrypt RC4 13 LOW"),
                "rabbit" to listOf("CryptoJS.Rabbit.decrypt Rabbit functions=decrypt"),
                "fixedKey" to listOf("$AES keySize=128 $CBC", "KEY CryptoJS.AES.encrypt AES 16 LOW"),
                // `changedOptions` hands `mode.ECB` on, `spread` `pad.NoPadding`: they may have been changed.
                "fixedHex" to listOf(
                    "CryptoJS.AES.decrypt AES functions=decrypt keySize=256 mode=ECB padding=NoPadding MEDIUM", "KEY CryptoJS.AES.decrypt AES 32 HIGH",
                ),
                "fixedIv" to listOf("$AES keySize=128 mode=CTR padding=NoPadding CONST_IV MEDIUM", "KEY CryptoJS.AES.encrypt AES 16 LOW"),
                "fixedIvEcb" to listOf("$AES keySize=128 mode=ECB padding=Pkcs7Padding MEDIUM", "KEY CryptoJS.AES.encrypt AES 16 LOW"),
                // With a key as text the IV is not used, and this key may be text.
                "fixedIvAnyKey" to listOf("$AES $CBC"),
                "hashedKey" to listOf("CryptoJS.SHA256 SHA256", "$AES $CBC CONST_IV"),
                "wrongSize" to listOf("$AES $CBC", "KEY CryptoJS.AES.encrypt AES 10 LOW"),
                "twoKeys" to listOf(
                    "CryptoJS.TripleDES.encrypt DESede functions=encrypt keySize=168 mode=CFB64 padding=Pkcs7Padding",
                    "KEY CryptoJS.TripleDES.encrypt DESede 24 LOW",
                ),
                "changedKey" to listOf("$AES $CBC"),
                "concatKey" to listOf("$AES $CBC"),
                "givenKey" to listOf("$AES $CBC"),
                "mode" to listOf("$AES padding=Pkcs7Padding"),
                "eitherMode" to listOf("$AES padding=Pkcs7Padding"),
                "undefinedMode" to listOf("$AES padding=Pkcs7Padding"),
                "spread" to listOf(AES),
                "laterMode" to listOf("$AES mode=ECB padding=Pkcs7Padding MEDIUM"),
                "changedOptions" to listOf(AES),
                "derive" to listOf("CryptoJS.PBKDF2 PBKDF2 iterations=1000"),
                "deriveHash" to listOf("CryptoJS.PBKDF2 PBKDF2WithHmacSHA512 iterations=600000"),
                "deriveDefault" to listOf("CryptoJS.PBKDF2 PBKDF2"),
                "deriveFixed" to listOf("CryptoJS.PBKDF2 PBKDF2WithHmacSHA1 iterations=1000 KDF_INPUT_CONST"),
                "md5" to listOf("CryptoJS.MD5 MD5"),
                "sha3" to emptyList(),
                "mac" to listOf("CryptoJS.HmacSHA256 HmacSHA256"),
                "fixedMac" to listOf("CryptoJS.HmacSHA1 HmacSHA1", "KEY CryptoJS.HmacSHA1 HmacSHA1 13 LOW"),
            ),
            "node-forge" to mapOf(
                "gcm" to listOf("forge.cipher.createCipher AES functions=encrypt mode=GCM"),
                "lower" to listOf("forge.cipher.createDecipher DESede functions=decrypt mode=CFB64"),
                "fixed" to listOf("forge.cipher.createCipher AES functions=encrypt keySize=128 mode=CBC", "KEY forge.cipher.createCipher AES 16 LOW"),
                // The library takes the key length: more than 8 bytes make Triple-DES, and "3DES" throws without 24.
                "desShort" to listOf("forge.cipher.createCipher DES functions=encrypt mode=CBC", "KEY forge.cipher.createCipher DES 8 LOW"),
                "desLong" to listOf("forge.cipher.createCipher DESede functions=encrypt keySize=168 mode=CBC", "KEY forge.cipher.createCipher DESede 24 LOW"),
                "desMiddle" to listOf("forge.cipher.createCipher DESede functions=encrypt mode=CBC", "KEY forge.cipher.createCipher DESede 16 LOW"),
                "desAny" to listOf("forge.cipher.createCipher DES or 3DES functions=encrypt LOW"),
                "tripleLong" to listOf("forge.cipher.createCipher DESede functions=encrypt keySize=168 mode=ECB", "KEY forge.cipher.createCipher DESede 24 LOW"),
                "tripleShort" to emptyList(),
                "digest" to emptyList(),
                // It throws.
                "noCipher" to emptyList(),
                "anyCipher" to listOf("forge.cipher.createCipher ? functions=encrypt LOW"),
                "pair" to listOf("$RSA keySize=1024"),
                "pairOptions" to listOf("$RSA keySize=3072"),
                "pairDefault" to listOf("$RSA keySize=2048"),
                "pairNoBits" to listOf("$RSA keySize=2048"),
                "pairAny" to listOf(RSA),
                "derive" to listOf("forge.pkcs5.pbkdf2 PBKDF2 iterations=1000"),
                "deriveText" to listOf("forge.pkcs5.pbkdf2 PBKDF2WithHmacSHA256 iterations=600000"),
                "deriveHash" to listOf("forge.pkcs5.pbkdf2 PBKDF2WithHmacSHA512 KDF_INPUT_CONST"),
            ),
            "import" to mapOf(
                "whole" to listOf("$AES $CBC"),
                "named" to listOf("CryptoJS.TripleDES.encrypt DESede functions=encrypt $CBC"),
            ),
            "imports" to mapOf(
                "whole" to listOf("CryptoJS.AES.decrypt AES functions=decrypt $CBC"),
                "forge" to listOf("forge.cipher.createCipher AES functions=encrypt mode=GCM"),
            ),
            "bare" to mapOf(
                "hash" to listOf("CryptoJS.SHA256 SHA256"),
                "inline" to listOf("CryptoJS.SHA256 SHA256"),
                "mac" to listOf("CryptoJS.HmacSHA1 HmacSHA1"),
                "fixedMac" to listOf("CryptoJS.HmacSHA1 HmacSHA1", "KEY CryptoJS.HmacSHA1 HmacSHA1 13 LOW"),
                "sha3" to emptyList(),
                "derive" to emptyList(),
            ),
            "jsencrypt" to mapOf(
                "lock" to listOf("JSEncrypt.encrypt RSA functions=encrypt padding=PKCS1Padding"),
                "oaep" to listOf("JSEncrypt.encryptOAEP RSA functions=encrypt mgfDigest=SHA-256 padding=OAEPWithSHA-256AndMGF1Padding"),
                "pair" to listOf("JSEncrypt.getPrivateKey RSA keySize=1024"),
                "pairSize" to listOf("JSEncrypt.getPublicKey RSA keySize=2048"),
                "pairText" to listOf("JSEncrypt.getKey RSA keySize=4096"),
                // A key may have been set.
                "pairAny" to emptyList(),
                "pairKey" to emptyList(),
                "pairSet" to emptyList(),
                "pairGiven" to emptyList(),
                "pairWritten" to emptyList(),
            ),
        ).flatMap { (library, cases) -> cases.map { (name, lines) -> "$library.$name" to lines } }.toMap()
    }
}
