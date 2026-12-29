package dev.cbomatic.cli

import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Files
import java.nio.file.Path
import javax.tools.ToolProvider
import kotlin.io.path.extension
import kotlin.io.path.invariantSeparatorsPathString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.Disabled
import org.junit.jupiter.api.io.TempDir

private const val LIBRARY_HELP_OFF = "v0.1.2 ships with AAR and JAR scanning off, so --help does not name it (REL12)"

/** Bank files of an AAR or JAR (A03b): every format is written, and none reads as an app's. */
class LibraryBankFilesTest {
    @TempDir
    lateinit var dir: Path

    private val scanned = "Scanned: a library (AAR or JAR), not a whole app. The app that uses it needs its own CBOM."

    private fun compile(vararg sources: Pair<String, String>): Map<String, ByteArray> {
        val work = Files.createTempDirectory(dir, "javac")
        val files = sources.map { (name, text) ->
            val f = work.resolve("src/$name.java")
            Files.createDirectories(f.parent)
            Files.writeString(f, text).toString()
        }
        val out = work.resolve("out")
        val args = listOf("--release", "17", "-d", out.toString()) + files
        check(ToolProvider.getSystemJavaCompiler().run(null, null, null, *args.toTypedArray()) == 0) { "javac failed" }
        return Files.walk(out).use { walk ->
            walk.filter { it.extension == "class" }.toList().associate { out.relativize(it).invariantSeparatorsPathString to Files.readAllBytes(it) }
        }
    }

    /** Calls that fill algorithm, protocol and key cells, with a bare `AES` and default TLS versions. */
    private val crypto = "com/example/sdk/Crypto" to "package com.example.sdk; public class Crypto { public Object run(byte[] b) throws Exception { " +
        "javax.crypto.Cipher.getInstance(\"AES\"); java.security.MessageDigest.getInstance(\"MD5\").digest(b); " +
        "javax.net.ssl.SSLContext.getInstance(\"TLS\"); new javax.crypto.spec.SecretKeySpec(\"0123456789abcdef\".getBytes(), \"AES\"); " +
        "return java.security.KeyPairGenerator.getInstance(\"RSA\"); } }"

    private val plain = "com/example/sdk/Plain" to "package com.example.sdk; public class Plain { public int one() { return 1; } }"

    private fun jar(classes: Map<String, ByteArray>, pom: Triple<String, String, String>? = null): ByteArray {
        val z = ZipBuilder()
        classes.toSortedMap().forEach { (n, b) -> z.add(n, b) }
        pom?.let { (g, a, v) -> z.add("META-INF/maven/$g/x/pom.properties", "groupId=$g\nartifactId=$a\nversion=$v\n".toByteArray()) }
        return z.build()
    }

    private val formats = "all,rbi,xlsx"

    private fun scan(name: String, bytes: ByteArray, vararg more: String): Pair<CliFx.Recorded, Path> {
        val input = Files.write(dir.resolve(name), bytes)
        val out = dir.resolve("out-$name")
        val (code, rec) = CliFx.real(dir, "scan", input.toString(), "-o", out.toString(), "--format", formats, "--bundle", *more, launcher = OpenLibraryScan)
        assertTrue(code == 0 || code == 4 || code == 5, "$code " + rec.errText + rec.out)
        return rec to out
    }

    private fun files(out: Path): Map<String, String> = Files.walk(out).use { w ->
        w.filter(Files::isRegularFile).toList()
    }.associate {
        out.relativize(it).invariantSeparatorsPathString to
            String(Files.readAllBytes(it), if (it.extension == "xlsx" || it.extension == "zip") Charsets.ISO_8859_1 else Charsets.UTF_8)
    }.toSortedMap()

    private fun Map<String, String>.row(file: String, start: String): String =
        getValue(file).lines().first { it.startsWith(start) || it.startsWith("\"$start") }

    /**
     * Where the words may stand: the sentences that name the other app, and two fixed row labels of the product file
     * whose value is "n/a (library)", and a key of summary.json whose value is null.
     */
    private val allowed = listOf(
        "the app that uses", // "... belong to the app that uses this library": about the other program
        "[CBOMatic] Scanned signer certificate SHA-256", // fixed row label of Table 8
        "[CBOMatic] versionCode", // fixed row label of Table 8
        "\"versionCode\": null", // fixed key of summary.json
    )

    private fun assertNotAnApp(all: Map<String, String>) {
        val hits = all.filterKeys { !it.endsWith(".log") && !it.endsWith(".zip") }.flatMap { (file, text) ->
            val rest = allowed.fold(text) { t, a -> t.replace(a, "", ignoreCase = true) }
            Regex("(?i)\\bthe app\\b|\\bAPK\\b|\\bsigner\\b|versionCode").findAll(rest).map {
                "$file: ${rest.substring(maxOf(0, it.range.first - 60), minOf(rest.length, it.range.last + 60)).replace('\n', ' ')}"
            }.toList()
        }
        assertTrue(hits.isEmpty(), hits.joinToString("\n"))
    }

    private fun assertBankFiles(all: Map<String, String>) {
        val csv = all.keys.filter { it.endsWith(".csv") }
        assertEquals(9, csv.size, "$csv")
        for (file in csv) assertTrue(all.getValue(file).removePrefix("\uFEFF").removePrefix("\"").startsWith("# $scanned"), file)
        for (file in listOf("submission/submission.html", "submission/cbom.cdx.json", "submission/cbom.xlsx", "READ-ME-FIRST.txt")) {
            assertTrue(scanned in all.getValue(file).replace("&#40;", "("), file)
        }
    }

    @Test
    fun `every format is written, each bank file says it is a library, and nothing reads as an app`() {
        val (rec, out) = scan("pay-sdk-3.2.1.jar", jar(compile(crypto), Triple("com.example", "pay-sdk", "3.2.1")))
        assertFalse("CBM-W012" in rec.errText, rec.errText)
        val all = files(out)
        assertBankFiles(all)
        assertNotAnApp(all)
        assertTrue("pay-sdk_3.2.1_cbom.zip" in all.keys, "${all.keys}")

        val product = "submission/certin-product.csv"
        assertTrue("pay-sdk,observed (pom.properties)" in all.row(product, "Model Name"), all.getValue(product))
        assertTrue("3.2.1,observed (pom.properties)" in all.row(product, "Version"), all.getValue(product))
        for (label in listOf("[CBOMatic] Package name", "[CBOMatic] versionCode", "[CBOMatic] Scanned signer", "[CBOMatic] App-signing")) {
            assertTrue("n/a (library)" in all.row(product, label), label + all.getValue(product))
        }
        assertTrue("libraries it needs but does not contain were not checked" in all.getValue(product))
        val dependsOn = "depends on the device and on the app that uses this library"
        assertTrue(dependsOn in all.getValue("submission/certin-protocols.csv"), all.getValue("submission/certin-protocols.csv"))
        assertTrue(dependsOn in all.getValue("submission/certin-algorithms.csv"), all.getValue("submission/certin-algorithms.csv"))
        assertTrue("SBI's Appendix-T form covers the whole app" in all.getValue("submission/sbi-appendix-t.csv"))

        val rbi = all.getValue("internal/rbi-annex-iii.csv")
        assertTrue("This library file only" in rbi && "Not visible in a library file" in rbi && "Library" in rbi, rbi)
        assertFalse("Not visible in an app" in rbi + all.getValue("internal/rbi-annex-v.csv"), rbi)

        val xlsx = all.getValue("submission/cbom.xlsx")
        assertTrue("Library (SDK)" in xlsx && "This file covers only the library" in xlsx && "SDK under analysis" !in xlsx)

        val html = all.getValue("submission/submission.html")
        assertTrue("CBOMatic CBOM submission: pay-sdk 3.2.1</title>" in html, html.take(600))

        val cbom = all.getValue("submission/cbom.cdx.json")
        assertTrue("\"group\": \"com.example\"" in cbom && "\"purl\": \"pkg:maven/com.example/pay-sdk@3.2.1\"" in cbom, cbom.take(3000))
    }

    @Test
    fun `no version is left out of names and is the vendor's to declare`() {
        val input = Files.write(dir.resolve("noversion.jar"), jar(compile(crypto)))
        val (code, rec) = CliFx.real(dir, "scan", input.toString(), "--format", formats, "--bundle", launcher = OpenLibraryScan)
        assertEquals(0, code, rec.errText + rec.out)
        val out = Files.list(dir.resolve("cbomatic-out")).use { it.toList() }.single()
        assertTrue(Regex("noversion_[0-9]{8}").matches(out.fileName.toString()), out.toString())
        val all = files(out)
        assertTrue("noversion_cbom.zip" in all.keys, "${all.keys}")
        assertTrue("Vendor to declare" in all.row("submission/certin-product.csv", "Version"))
        val html = all.getValue("submission/submission.html")
        assertTrue("noversion.jar, version not determined</title>" in html && "(0)" !in html, html.take(600))
        assertFalse("purl" in all.getValue("submission/cbom.cdx.json"))
        assertBankFiles(all)
        assertNotAnApp(all)
    }

    @Test
    fun `a given version is not a Maven fact`() {
        val bytes = jar(compile(plain), Triple("com.example", "pay-sdk", "3.2.1"))
        val (_, out) = scan("pay-sdk.jar", bytes, "--subject-version", "9")
        val all = files(out)
        assertFalse("purl" in all.getValue("submission/cbom.cdx.json") || "\"group\"" in all.getValue("submission/cbom.cdx.json"))
        assertTrue("9,declared" in all.row("submission/certin-product.csv", "Version"))
        assertTrue("pay-sdk_9_cbom.zip" in all.keys, "${all.keys}")
    }

    @Test
    fun `a hostile library name stays inside its cell and its file name`() {
        val name = "=cmd|x<script>..\\\\..\\\\y"
        val input = Files.write(dir.resolve("h.jar"), jar(compile(crypto), Triple("com.example", name, "1.0/../2")))
        val (code, rec) = CliFx.real(dir, "scan", input.toString(), "--format", formats, "--bundle", launcher = OpenLibraryScan)
        assertEquals(0, code, rec.errText + rec.out)
        val out = Files.list(dir.resolve("cbomatic-out")).use { it.toList() }.single()
        assertTrue(Regex("[A-Za-z0-9._-]+").matches(out.fileName.toString()), out.toString())
        val all = files(out)
        assertTrue(all.keys.single { it.endsWith(".zip") }.matches(Regex("[A-Za-z0-9._-]+")), "${all.keys}")
        assertFalse("<script>" in all.getValue("submission/submission.html"))
        assertFalse("purl" in all.getValue("submission/cbom.cdx.json"))
        for (file in all.keys.filter { it.endsWith(".csv") }) assertFalse(Regex("(^|,|\"\\n)=cmd").containsMatchIn(all.getValue(file)), file)
    }

    @Test
    fun `Windows device names are not used as they are`() {
        assertEquals("_nul_1.0", OutputFolder.libraryName("nul", "1.0", "x.jar"))
        assertEquals("_CON.core", OutputFolder.libraryName("CON.core", null, "x.jar"))
        assertEquals("console_2", OutputFolder.libraryName("console", "2", "x.jar"))
    }

    @Test
    fun `no asset is said as not found, with the coverage`() {
        val (_, out) = scan("empty.jar", jar(compile(plain)))
        val all = files(out)
        assertBankFiles(all)
        assertNotAnApp(all)
        assertTrue("No Algorithms found in analysed code (coverage: FULL" in all.getValue("submission/certin-algorithms.csv"))
        assertTrue("No cryptographic asset found in the analysed part" in all.getValue("internal/rbi-annex-iii.csv"))
    }

    @Test
    fun `MINIMAL coverage is on every bank file`() {
        val (_, out) = scan("cut.jar", jar(compile(plain).mapValues { it.value.copyOf(40) }))
        val all = files(out)
        assertBankFiles(all)
        assertNotAnApp(all)
        for (file in all.keys.filter { it.endsWith(".csv") && it.startsWith("submission/") }) assertTrue("MINIMAL" in all.getValue(file), file)
        assertTrue("lower bound" in all.getValue("submission/submission.html"))
        assertTrue("MINIMAL" in all.getValue("submission/cbom.xlsx"))
    }

    @Test
    fun `a crypto library's CSV files say that its algorithms are not listed`() {
        val provider = "com/acme/jce/AcmeProvider" to "package com.acme.jce; public class AcmeProvider extends java.security.Provider { " +
            "public AcmeProvider() { super(\"ACME\", 1.0, \"acme\"); } " +
            "public Object make(String n) throws Exception { return javax.crypto.Cipher.getInstance(n); } }"
        val (_, out) = scan("prov.jar", jar(compile(provider)))
        val all = files(out)
        for (file in all.keys.filter { it.endsWith(".csv") }) {
            assertTrue("# Not complete: This library implements cryptography itself." in all.getValue(file), file)
            assertTrue("crypto call(s) inside cryptography code" in all.getValue(file), file)
        }
        assertNotAnApp(all)
    }

    @Test
    fun `a version text in the code of a known library is offered, not claimed`() {
        val bc = "org/bouncycastle/jce/provider/BouncyCastleProvider" to "package org.bouncycastle.jce.provider; " +
            "public class BouncyCastleProvider extends java.security.Provider { public BouncyCastleProvider() { " +
            "super(\"BC\", 1.87, \"BouncyCastle Security Provider v1.87\"); } }"
        val (_, out) = scan("bcx.jar", jar(compile(bc)))
        val all = files(out)
        assertTrue("Vendor to declare (version text in the code: 1.87)" in all.row("submission/certin-product.csv", "Version"))
        assertTrue("version text in the code: 1.87" in all.getValue("READ-ME-FIRST.txt"))
        val subject = all.getValue("submission/cbom.cdx.json").substringAfter("\"component\"").substringBefore("\"properties\"")
        assertFalse("\"version\"" in subject, subject)
        assertTrue("bcx_cbom.zip" in all.keys, "${all.keys}")
    }

    private fun digest(pkg: String) = "$pkg/Hash" to "package ${pkg.replace('/', '.')}; public class Hash { public Object run() throws Exception { " +
        "return java.security.MessageDigest.getInstance(\"MD5\"); } }"

    private fun aar(classes: Map<String, ByteArray>, libs: Map<String, ByteArray> = emptyMap(), pkg: String = "com.example.paysdk"): ByteArray {
        val z = ZipBuilder()
        z.add("AndroidManifest.xml", "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"$pkg\"/>".toByteArray())
        z.add("classes.jar", jar(classes))
        libs.toSortedMap().forEach { (n, b) -> z.add("libs/$n", b) }
        return z.build()
    }

    /** TLS versions and suites set at run time in one place, the platform default in another. */
    private val tls = "com/example/sdk/Tls" to "package com.example.sdk; public class Tls { public void set(javax.net.ssl.SSLSocket s, String[] p) " +
        "throws Exception { s.setEnabledProtocols(p); s.setEnabledCipherSuites(p); javax.net.ssl.SSLContext.getInstance(\"TLS\"); } }"

    @Test
    fun `values not resolved are not determined, and Appendix-T lists what differs`() {
        val (_, out) = scan("tls.jar", jar(compile(tls)))
        val all = files(out)
        val protocols = all.getValue("submission/certin-protocols.csv")
        assertTrue("not determined [F2]" in protocols && "[F4]" in protocols, protocols)
        assertTrue("# F2: Not determined: the scan could not read this value from the library file" in protocols, protocols)
        for ((file, text) in all) assertFalse("not visible in the library file [F2]" in text, file)
        val row = all.row("submission/sbi-appendix-t.csv", "3.3")
        assertTrue("2 distinct: " in row && "[F2]" in row && "[F4]" in row && "[F3]" !in row, row)
        val readMe = all.getValue("READ-ME-FIRST.txt")
        assertTrue("[F2] items: not determined: the scan could not read the value" in readMe, readMe)
    }

    @Test
    fun `every CSV and the workbook say second what was not checked, and the page does not claim unread code`() {
        val (_, out) = scan("cut2.jar", jar(compile(plain).mapValues { it.value.copyOf(40) }))
        val all = files(out)
        val notChecked = "# Signature, permissions and network settings belong to the app that uses this library"
        for (file in all.keys.filter { it.endsWith(".csv") }) {
            assertTrue(all.getValue(file).lines()[1].removePrefix("\"").startsWith(notChecked), file + " " + all.getValue(file).lines()[1])
        }
        assertTrue(notChecked in all.getValue("submission/cbom.xlsx"))
        val html = all.getValue("submission/submission.html")
        assertTrue("This inventory is a lower bound. The reasons are listed below." in html, html.take(1500))
        assertFalse("parts of the code could not be analysed" in html)
    }

    @Test
    fun `an AAR shows its manifest package as the package name, a JAR has none`() {
        val (_, out) = scan("np.aar", aar(compile(plain)))
        val product = "submission/certin-product.csv"
        assertTrue("com.example.paysdk,observed" in files(out).row(product, "[CBOMatic] Package name"), files(out).getValue(product))
        val (_, jarOut) = scan("np.jar", jar(compile(plain)))
        assertTrue("n/a (library)" in files(jarOut).row(product, "[CBOMatic] Package name"))
    }

    private fun dependencies(all: Map<String, String>): List<String> =
        all.row("submission/certin-product.csv", "Software Dependencies").substringAfter("Dependencies").trim('"', ',').split("; ").map { it.trim('"', '\'') }

    @Test
    fun `two bundled jars never become one component by their names`() {
        val names = listOf(
            "aes-128.jar", "aes-256.jar", "crypto-2.jar", "crypto-3.jar", "foo.jar", "foo-1.0.jar",
            "bc-1.0-api.jar", "bc-1.0-impl.jar", "log4j-1.2-api-2.17.jar", "-1.0.jar", "solo-4.12.0.jar",
        )
        val libs = names.mapIndexed { i, n -> n to jar(compile(digest("org/dep$i/x"))) }.toMap()
        val (_, out) = scan("deps.aar", aar(compile(plain), libs))
        val deps = dependencies(files(out))
        for (n in names - "log4j-1.2-api-2.17.jar" - "solo-4.12.0.jar") assertTrue(n in deps, "$n $deps")
        assertTrue("log4j-1.2-api.jar" in deps && "solo.jar" in deps, "$deps")
    }

    @Test
    fun `two bundled jars with one Maven name keep their file names`() {
        val libs = listOf("a-1.jar", "b-1.jar").mapIndexed { i, n ->
            n to jar(compile(digest("com/dep/p$i")), Triple("com.dep", "same", "1.$i"))
        }.toMap()
        val (_, out) = scan("same.aar", aar(compile(plain), libs))
        val deps = dependencies(files(out))
        assertTrue("a-1.jar" in deps && "b-1.jar" in deps, "$deps")
    }

    @Test
    fun `a purl needs the classes under the whole groupId`() {
        val (_, out) = scan("common.jar", jar(compile(digest("com/example/sdk")), Triple("com.example.common", "common", "7.7")))
        val cbom = files(out).getValue("submission/cbom.cdx.json")
        assertFalse("purl" in cbom || "\"group\"" in cbom, cbom.take(2000))
    }

    @Test
    fun `a purl needs the artifact's name in the file name`() {
        val classes = compile(digest("com/example/sdk"), digest("com/example/common"))
        val bundled = Triple("com.example", "common", "7.7")
        for ((name, expected) in listOf("shortgroup.jar" to false, "my-common-7.7.jar" to false, "common.jar" to true, "common-7.7.jar" to true)) {
            val input = Files.write(dir.resolve(name), jar(classes, bundled))
            val (code, rec) = CliFx.real(dir, "scan", input.toString(), "-o", dir.resolve("o-$name").toString(), "--format", formats, launcher = OpenLibraryScan)
            assertEquals(0, code, rec.errText + rec.out)
            val cbom = files(dir.resolve("o-$name")).getValue("submission/cbom.cdx.json")
            assertEquals(expected, "pkg:maven/com.example/common@7.7" in cbom, name)
            assertEquals(expected, "\"group\": \"com.example\"" in cbom, name)
        }
    }

    @Test
    fun `half a character in Maven data does not make a finished scan partial`() {
        val versions = "half.jar" to jar(compile(plain), Triple("com.example", "pay", "1\\ud800"))
        val cut = "cut3.jar" to jar(compile(plain), Triple("com.example", "a".repeat(199) + "\\ud83d\\ude00", "1"))
        for ((name, bytes) in listOf(versions, cut)) {
            val input = Files.write(dir.resolve(name), bytes)
            val (code, rec) = CliFx.real(dir, "scan", input.toString(), "-o", dir.resolve("o-$name").toString(), "--format", formats, "--bundle", launcher = OpenLibraryScan)
            assertEquals(0, code, rec.errText + rec.out)
        }
    }

    @Test
    fun `a supplement name and version are used everywhere and give no purl`() {
        val supplement = Files.writeString(dir.resolve("s.yaml"), "schemaVersion: 1\nproduct:\n  name: Other\n  version: \"9\"\n")
        val bytes = jar(compile(plain), Triple("com.example", "pay-sdk", "3.2.1"))
        val (_, out) = scan("pay-sdk.jar", bytes, "--supplement", supplement.toString())
        val all = files(out)
        // The scanned file is named after the library, so its file name is the one place where that name may stay.
        fun withoutFileName(file: String) = all.getValue(file).replace("pay-sdk.jar", "")
        val cbom = withoutFileName("submission/cbom.cdx.json")
        assertFalse("purl" in cbom || "\"group\"" in cbom || "pay-sdk" in cbom, cbom.take(3000))
        assertTrue("CBOMatic CBOM submission: Other 9</title>" in all.getValue("submission/submission.html"))
        assertTrue("9,declared" in all.row("submission/certin-product.csv", "[CBOMatic] versionName"))
        assertFalse("pay-sdk" in withoutFileName("READ-ME-FIRST.txt"), all.getValue("READ-ME-FIRST.txt"))
        assertTrue("Other_9_cbom.zip" in all.keys, "${all.keys}")
    }

    private val weakRsa = "com/example/sdk/Weak" to "package com.example.sdk; public class Weak { public Object make(boolean b) throws Exception { " +
        "java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance(\"RSA\"); g.initialize(2048); " +
        "if (b) g.initialize(1024); return g.generateKeyPair(); } }"

    @Test
    fun `a JAR that may make a 1024 bit RSA key says so first in every bank file`() {
        val provider = "com/acme/jce/AcmeProvider" to "package com.acme.jce; public class AcmeProvider extends java.security.Provider { " +
            "public AcmeProvider() { super(\"ACME\", 1.0, \"acme\"); } " +
            "public Object make(String n) throws Exception { return javax.crypto.Cipher.getInstance(n); } }"
        val (_, out) = scan("weak.jar", jar(compile(weakRsa, provider)))
        val all = files(out)
        val note = "more than one RSA key size (1024, 2048)"
        for (file in all.keys.filter { it.endsWith(".csv") && !it.endsWith("findings.csv") }) {
            val first = all.getValue(file).lines().map { it.removePrefix("\uFEFF").removePrefix("\"") }.first { it.startsWith("# Not complete: ") }
            assertTrue(note in first, "$file: $first")
        }
        assertTrue(note in all.getValue("submission/cbom.xlsx"))
        val html = all.getValue("submission/submission.html")
        assertTrue(html.substringAfter("<li>").substringBefore("</li>").contains("RSA-SIZE-MAY-BE-WEAK"), html.substringAfter("<li>").take(300))
        val readMe = all.getValue("READ-ME-FIRST.txt").substringAfter("\nCOVERAGE:").lines()[1]
        assertTrue("RSA-SIZE-MAY-BE-WEAK" in readMe, readMe)
        val cbom = all.getValue("submission/cbom.cdx.json")
        assertEquals(1, cbom.split("cbomatic:coverageSignal:RSA-SIZE-MAY-BE-WEAK").size - 1)
    }

    @Test
    fun `folder names keep the version, drop the file extension and never start with a dash`() {
        assertEquals("noversion", OutputFolder.libraryName("noversion.jar", null, "noversion.jar"))
        assertEquals("sdk_2", OutputFolder.libraryName("sdk.aar", "2", "sdk.aar"))
        assertEquals("_-rf", OutputFolder.libraryName("-rf", null, "x.jar"))
        val long = OutputFolder.libraryName("n".repeat(120), "1.2.3", "x.jar")
        assertTrue(long.length == 80 && long.endsWith("n_1.2.3"), long)
        val folder = OutputFolder(emptySet()).defaultLibraryName("n".repeat(120), "1.2.3", "x.jar", java.time.LocalDate.of(2026, 12, 27))
        assertTrue(folder.length == 80 && folder.endsWith("n_1.2.3_20261227"), folder)
    }

    @Test
    @Disabled(LIBRARY_HELP_OFF)
    fun `the help names the folder and zip of a library`() {
        val (_, rec) = CliFx.real(dir, "scan", "--help")
        val help = "${rec.out} ${rec.errText}".replace(Regex("\\s+"), " ")
        assertTrue(help.split("AAR or JAR: <name>[_<version>]").size == 3, help)
    }

    @Test
    fun `READ-ME says what Appendix-T covers and names no app for the log`() {
        val input = Files.write(dir.resolve("r.jar"), jar(compile(crypto)))
        val (code, rec) = CliFx.real(dir, "scan", input.toString(), "-o", dir.resolve("o").toString(), "--format", "appendix-t", launcher = OpenLibraryScan)
        assertEquals(0, code, rec.errText + rec.out)
        val readMe = Files.readString(dir.resolve("o/READ-ME-FIRST.txt"))
        assertTrue("This file covers only the library." in readMe && "no library content" in readMe, readMe)
    }

    @Test
    fun `the PSB sheet offers the version text in the code, and a zero-width space is shown`() {
        val bc = "org/bouncycastle/jce/provider/BouncyCastleProvider" to "package org.bouncycastle.jce.provider; " +
            "public class BouncyCastleProvider extends java.security.Provider { public BouncyCastleProvider() { " +
            "super(\"BC\", 1.87, \"BouncyCastle Security Provider v1.87\"); } }"
        val (_, out) = scan("bcy.jar", jar(compile(bc)))
        assertTrue("Vendor to declare (version text in the code: 1.87); supplier:" in files(out).getValue("submission/cbom.xlsx"))
        val (_, zw) = scan("zw.jar", jar(compile(plain), Triple("com.example", "pay\\u200bsdk", "1")))
        for ((file, text) in files(zw)) if (!file.endsWith(".zip") && !file.endsWith(".xlsx")) assertFalse('\u200B' in text, file)
    }

    @Test
    fun `a file name in a coverage detail is not reworded`() {
        val name = "lib/the app file.dll"
        assertEquals(
            "part of the library was not read ($name)",
            dev.cbomatic.api.CodeMeanings.forLibrary("part of the app was not read ($name)", listOf(name)),
        )
    }
}
