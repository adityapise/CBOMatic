package dev.cbomatic.cli

import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.ElfBuilder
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
import org.junit.jupiter.api.io.TempDir

/** `scan sdk.aar` and `scan sdk.jar` end to end (A03a). */
class LibraryScanTest {
    @TempDir
    lateinit var dir: Path

    /** Class files by entry name, compiled with the JDK's own compiler. */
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

    private val hasher = "com/example/sdk/Hasher" to
        "package com.example.sdk; public class Hasher { public byte[] run(byte[] b) throws Exception { " +
        "return java.security.MessageDigest.getInstance(\"MD5\").digest(b); } }"

    private fun jar(classes: Map<String, ByteArray>): ByteArray {
        val z = ZipBuilder()
        classes.toSortedMap().forEach { (n, b) -> z.add(n, b) }
        return z.build()
    }

    private fun aar(classesJar: ByteArray): ZipBuilder = ZipBuilder()
        .add("AndroidManifest.xml", "<manifest package=\"com.example.sdk\"/>".toByteArray())
        .add("classes.jar", classesJar)

    private fun scan(name: String, bytes: ByteArray, vararg more: String): Triple<Int, CliFx.Recorded, Path> {
        val input = Files.write(dir.resolve(name), bytes)
        val out = dir.resolve("out-$name")
        val (code, rec) = CliFx.real(dir, "scan", input.toString(), "-o", out.toString(), *more)
        return Triple(code, rec, out)
    }

    private fun cbom(out: Path): String = Files.readString(out.resolve("submission/cbom.cdx.json"))

    private fun level(out: Path): String = Regex("coverageLevel\",\\s*\"value\"\\s*:\\s*\"([A-Z]+)").find(cbom(out))?.groupValues?.get(1)
        ?: error("no coverage level")

    private val other = "com/example/other/Other" to "package com.example.other; public class Other { public int one() { return 1; } }"

    @Test
    fun `an undamaged library is not MINIMAL, as JAR and as AAR`() {
        val classes = compile(hasher, other)
        for ((name, bytes) in listOf("good.jar" to jar(classes), "good.aar" to aar(jar(classes)).build())) {
            val (code, rec, out) = scan(name, bytes)
            assertEquals(0, code, rec.errText + rec.out)
            assertEquals("FULL", level(out), cbom(out))
        }
    }

    @Test
    fun `a class that cannot be converted makes the scan partial and is named`() {
        val classes = compile(hasher, other)
        val name = "com/example/other/Other.class"
        val (code, rec, out) = scan("cut.jar", jar(classes + (name to classes.getValue(name).copyOf(40))))
        assertEquals(4, code, rec.errText + rec.out)
        assertEquals("REDUCED", level(out))
        val report = Files.readString(out.resolve("internal/report.md"))
        assertTrue("D8-NOT-A-CLASS" in report && "Other.class" in report, report)
        assertTrue("MD5" in cbom(out))
    }

    @Test
    fun `a damaged classes jar beside a good lib jar is never FULL`() {
        val bad = jar(compile(other).mapValues { it.value.copyOf(40) })
        val (code, rec, out) = scan("half.aar", aar(bad).add("libs/good.jar", jar(compile(hasher))).build())
        assertEquals(4, code, rec.errText + rec.out)
        assertTrue(level(out) != "FULL", cbom(out))
    }

    @Test
    fun `no class converted is MINIMAL and partial`() {
        val (code, rec, out) = scan("none.jar", jar(compile(other).mapValues { it.value.copyOf(40) }))
        assertTrue(code == 4 || code == 5, "$code " + rec.errText + rec.out)
        assertEquals("MINIMAL", level(out))
    }

    @Test
    fun `an AAR gives a CBOM with the algorithm, and the evidence names the class entry`() {
        val (code, rec, out) = scan("sdk.aar", aar(jar(compile(hasher))).build())
        assertEquals(0, code, rec.errText + rec.out)
        val cbom = cbom(out)
        assertTrue("MD5" in cbom, cbom)
        assertTrue("classes.jar!/com/example/sdk/Hasher.class" in cbom, cbom)
        assertFalse("classes.dex" in cbom, cbom)
    }

    private val rsa by lazy { CertBuilder.rsa() }

    @Test
    fun `native libraries, assets, values and build files of an AAR are covered`() {
        val pem = CertBuilder.pem("PUBLIC KEY", rsa.public.encoded)
        val cert = CertBuilder.selfSigned(rsa)
        val body = java.util.Base64.getEncoder().encodeToString(rsa.public.encoded)
        val lib = aar(jar(compile(hasher)))
            .add("jni/arm64-v8a/libkeys.so", ElfBuilder().rodata("hello", pem).build())
            .add("assets/ca.pem", CertBuilder.pem("CERTIFICATE", cert).toByteArray())
            .add("res/values/values.xml", "<resources><string name=\"server_key\">$body</string></resources>".toByteArray())
            .add("proguard.txt", "-keep class x".toByteArray())
            .add("R.txt", "int x y 1".toByteArray())
        val (code, rec, out) = scan("full.aar", lib.build())
        assertEquals(0, code, rec.errText + rec.out)
        val cbom = cbom(out)
        for (place in listOf("jni/arm64-v8a/libkeys.so", "assets/ca.pem", "@string/server_key")) assertTrue(place in cbom, place)
        assertEquals("FULL", level(out))
        assertTrue("build files" in Files.readString(out.resolve("internal/report.md")))
    }

    @Test
    fun `a manifest with network settings or a desktop native library reduces coverage`() {
        val lib = ZipBuilder()
            .add("AndroidManifest.xml", "<manifest package=\"a.b\"><application xmlns:android=\"a\" android:usesCleartextTraffic=\"true\"/></manifest>".toByteArray())
            .add("classes.jar", jar(compile(hasher))).add("libs/x.dll", ByteArray(4))
        val (_, _, out) = scan("net.aar", lib.build())
        assertEquals("REDUCED", level(out))
        val report = Files.readString(out.resolve("internal/report.md"))
        assertTrue("LIB-NETWORK-SETTINGS" in report && "LIB-OTHER-NATIVE" in report, report)
    }

    @Test
    fun `hostile XML in the manifest and the values is not expanded`() {
        val secret = Files.writeString(dir.resolve("secret.txt"), "TOPSECRETVALUE".repeat(8))
        val dtd = "<?xml version=\"1.0\"?><!DOCTYPE manifest [<!ENTITY x SYSTEM \"${secret.toUri()}\">]>"
        val lib = ZipBuilder()
            .add("AndroidManifest.xml", "$dtd<manifest package=\"a.b\" versionName=\"&x;\">&x;</manifest>".toByteArray())
            .add("classes.jar", jar(compile(hasher)))
            .add("res/values/values.xml", "$dtd<resources><string name=\"k\">&x;</string></resources>".toByteArray())
        val (code, rec, out) = scan("xxe.aar", lib.build())
        assertEquals(4, code, rec.errText + rec.out)
        assertEquals("REDUCED", level(out))
        val all = Files.walk(out).use { w -> w.filter(Files::isRegularFile).toList() }.joinToString("") { String(Files.readAllBytes(it), Charsets.ISO_8859_1) }
        assertFalse("TOPSECRET" in all)
    }

    private fun pom(artifact: String, version: String): ByteArray = "groupId=com.example\nartifactId=$artifact\nversion=$version\n".toByteArray()

    private fun subject(out: Path): String = cbom(out).substringAfter("\"component\"").substringBefore("\"properties\"")

    private fun files(out: Path): List<String> = Files.walk(out).use { w ->
        w.filter(Files::isRegularFile).map { out.relativize(it).toString().replace('\\', '/') }.toList()
    }.sorted()

    @Test
    fun `name and version come from Maven data, then the manifest, then the file name`() {
        val classes = compile(hasher)
        val withPom = ZipBuilder()
        classes.toSortedMap().forEach { (n, b) -> withPom.add(n, b) }
        withPom.add("META-INF/maven/g/pay-sdk/pom.properties", pom("pay-sdk", "3.2.1"))
        val (code, rec, out) = scan("pay-sdk-3.2.1.jar", withPom.build())
        assertEquals(0, code, rec.errText + rec.out)
        assertTrue("\"pay-sdk\"" in subject(out) && "3.2.1" in subject(out) && "\"library\"" in subject(out), subject(out))
        assertFalse(cbom(out).contains("signerCert") || cbom(out).contains("app-signing"), cbom(out))
        val readMe = Files.readString(out.resolve("READ-ME-FIRST.txt"))
        assertTrue("were not checked" in readMe, readMe)
        assertFalse("the app's" in readMe, readMe)

        // Two pom.properties name nothing; the file name gives the name, never the version.
        val two = ZipBuilder()
        classes.toSortedMap().forEach { (n, b) -> two.add(n, b) }
        two.add("META-INF/maven/g/a/pom.properties", pom("a", "1.0")).add("META-INF/maven/g/b/pom.properties", pom("b", "2.0"))
        val (_, _, out2) = scan("y-9.9.jar", two.build())
        assertTrue("y-9.9.jar" in subject(out2) && "\"version\"" !in subject(out2), subject(out2))
        assertTrue("not determined" in cbom(out2))
        assertFalse("\"9.9\"" in subject(out2))

        val manifest = ZipBuilder().add("AndroidManifest.xml", "<manifest package=\"com.acme.sdk\" versionName=\"7.0\"/>".toByteArray())
            .add("classes.jar", jar(classes))
        val (_, _, out3) = scan("z.aar", manifest.build())
        assertTrue("com.acme.sdk" in subject(out3) && "7.0" in subject(out3), subject(out3))

        val (_, _, out4) = scan("w.aar", manifest.build(), "--subject-name", "My SDK", "--subject-version", "1.2")
        assertTrue("My SDK" in subject(out4) && "\"1.2\"" in subject(out4), subject(out4))
    }

    /** A jar of the classes of [pkg] with one `pom.properties`. */
    private fun mavenJar(pkg: String, group: String, artifact: String, version: String): ByteArray {
        val z = ZipBuilder()
        compile("$pkg/Hasher" to hasher.second.replace("package com.example.sdk;", "package ${pkg.replace('/', '.')};"))
            .forEach { (n, b) -> z.add(n, b) }
        return z.add("META-INF/maven/$group/$artifact/pom.properties", "groupId=$group\nartifactId=$artifact\nversion=$version\n".toByteArray()).build()
    }

    private fun productRow(out: Path, label: String): String =
        Files.readString(out.resolve("submission/certin-product.csv")).lineSequence().single { label in it }

    @Test
    fun `one bundled pom of a fat jar does not name the file`() {
        val (code, rec, out) = scan("acme-sdk.jar", mavenJar("com/acme/common", "com.acme", "common", "1.4"))
        assertEquals(0, code, rec.errText + rec.out)
        assertTrue("\"acme-sdk.jar\"" in subject(out) && "\"version\"" !in subject(out) && "pkg:maven" !in subject(out), subject(out))

        val (_, _, renamed) = scan("sdk.jar", mavenJar("com/example/sdk", "com.example", "pay-sdk", "3.2.1"))
        assertTrue("\"sdk.jar\"" in subject(renamed) && "3.2.1" !in subject(renamed), subject(renamed))
    }

    @Test
    fun `another version in the file name leaves the version open and gives no address`() {
        val (code, rec, out) = scan("common-8.0.jar", mavenJar("com/acme", "com.acme", "common", "7.7"))
        assertEquals(0, code, rec.errText + rec.out)
        val s = subject(out)
        assertTrue("\"common\"" in s && "\"version\"" !in s && "7.7" !in s && "pkg:maven" !in s, s)
        assertTrue("Vendor to declare" in productRow(out, "[CBOMatic] versionName"), productRow(out, "[CBOMatic] versionName"))

        val inside = aar(mavenJar("com/acme", "com.acme", "common", "7.7")).build()
        val (_, _, out2) = scan("common-8.1.aar", ZipBuilder()
            .add("AndroidManifest.xml", "<manifest package=\"com.acme\" versionName=\"7.7\"/>".toByteArray())
            .add("classes.jar", mavenJar("com/acme", "com.acme", "common", "7.7")).build())
        assertTrue("\"version\"" !in subject(out2), subject(out2))

        val (_, _, same) = scan("common-v7.7.aar", inside)
        assertTrue("\"7.7\"" in subject(same), subject(same))
    }

    private fun manifestAar(version: String): ByteArray = ZipBuilder()
        .add("AndroidManifest.xml", "<manifest package=\"com.example.sdk\" versionName=\"$version\"/>".toByteArray())
        .add("classes.jar", jar(compile(hasher))).build()

    @Test
    fun `a manifest version that the file name contradicts is not taken, with no pom too`() {
        val (code, rec, out) = scan("sdk-4.2.aar", manifestAar("1.0"))
        assertEquals(0, code, rec.errText + rec.out)
        assertTrue("\"version\"" !in subject(out), subject(out))

        val (_, _, release) = scan("sdk-4.2-release.aar", manifestAar("4.2"))
        assertTrue("\"4.2\"" in subject(release), subject(release))

        val (_, _, pom) = scan("common-7.7-release.jar", mavenJar("com/acme", "com.acme", "common", "7.7"))
        assertTrue("\"7.7\"" in subject(pom), subject(pom))
    }

    @Test
    fun `an artifact whose name ends in a number keeps its version`() {
        val (code, rec, out) = scan("sdk-2.jar", mavenJar("com/example/sdk", "com.example", "sdk-2", "3.0"))
        assertEquals(0, code, rec.errText + rec.out)
        assertTrue("\"sdk-2\"" in subject(out) && "\"3.0\"" in subject(out), subject(out))
    }

    @Test
    fun `one bundled pom does not name a libs jar`() {
        val inner = mavenJar("com/acme/common", "com.acme", "common", "1.4")
        val (code, rec, out) = scan("fatlibs.aar", aar(jar(compile(other))).add("libs/acme-sdk.jar", inner).build())
        assertEquals(0, code, rec.errText + rec.out)
        val cbom = cbom(out)
        assertTrue("\"acme-sdk.jar\"" in cbom && "\"common\"" !in cbom, cbom)
    }

    @Test
    fun `Maven data that fits the file's name stays observed`() {
        for ((file, jar, name, version) in listOf(
            listOf("gson-2.10.1.jar", "com/google/gson|com.google.code.gson", "gson", "2.10.1"),
            listOf("guava-33.0.0-android.jar", "com/google/common|com.google.guava", "guava", "33.0.0-android"),
            listOf("pay-sdk.jar", "com/example/sdk|com.example", "pay-sdk", "3.2.1"),
        )) {
            val (pkg, group) = jar.split('|')
            val (code, rec, out) = scan(file, mavenJar(pkg, group, name, version))
            assertEquals(0, code, rec.errText + rec.out)
            assertTrue("\"$name\"" in subject(out) && "\"$version\"" in subject(out), subject(out))
            assertTrue("observed (pom.properties)" in productRow(out, "[CBOMatic] versionName"))
        }
    }

    @Test
    fun `a declared version does not replace the file's own in the versionName row`() {
        val (code, rec, out) = scan("pay-sdk-3.2.1.jar", mavenJar("com/example/sdk", "com.example", "pay-sdk", "3.2.1"), "--subject-version", "9.9")
        assertEquals(0, code, rec.errText + rec.out)
        assertTrue("\"9.9\"" in subject(out), subject(out))
        val row = productRow(out, "[CBOMatic] versionName")
        assertTrue("3.2.1" in row && "observed (pom.properties)" in row && "9.9" !in row, row)

        val (_, _, manifest) = scan("m.aar", ZipBuilder()
            .add("AndroidManifest.xml", "<manifest package=\"com.acme.sdk\" versionName=\"7.0\"/>".toByteArray())
            .add("classes.jar", jar(compile(hasher))).build(), "--subject-version", "9.9")
        val fromManifest = productRow(manifest, "[CBOMatic] versionName")
        assertTrue("7.0" in fromManifest && "observed (manifest versionName)" in fromManifest, fromManifest)

        val (_, _, none) = scan("n.jar", jar(compile(hasher)), "--subject-version", "9.9")
        val without = productRow(none, "[CBOMatic] versionName")
        assertTrue("Vendor to declare" in without && "9.9" !in without, without)
    }

    @Test
    fun `Maven data of a shaded jar does not name the library`() {
        val own = "com/acme/pay/Pay" to "package com.acme.pay; public class Pay { public int one() { return 1; } }"
        val two = "com/acme/pay/Two" to "package com.acme.pay; public class Two {}"
        val gson = "com/google/gson/Gson" to "package com.google.gson; public class Gson {}"
        val classes = ZipBuilder()
        compile(own, two, gson).toSortedMap().forEach { (n, b) -> classes.add(n, b) }
        classes.add("META-INF/maven/com.google.code.gson/gson/pom.properties", "groupId=com.google.code.gson\nartifactId=gson\nversion=2.10.1\n".toByteArray())
        val lib = ZipBuilder().add("AndroidManifest.xml", "<manifest package=\"com.acme.pay\"/>".toByteArray()).add("classes.jar", classes.build())
        val (code, rec, out) = scan("shaded.aar", lib.build())
        assertEquals(0, code, rec.errText + rec.out)
        assertTrue("\"com.acme.pay\"" in subject(out) && "2.10.1" !in subject(out), subject(out))
    }

    @Test
    fun `a crypto provider says that its algorithms are not listed, and counts the calls it drops`() {
        val provider = "com/acme/jce/AcmeProvider" to "package com.acme.jce; public class AcmeProvider extends java.security.Provider { " +
            "public AcmeProvider() { super(\"ACME\", 1.0, \"acme\"); } " +
            "public Object make(String n) throws Exception { return javax.crypto.Cipher.getInstance(n); } }"
        val (code, rec, out) = scan("prov.jar", jar(compile(provider)))
        assertEquals(0, code, rec.errText + rec.out)
        assertEquals("REDUCED", level(out))
        val cbom = cbom(out)
        assertTrue("This library implements cryptography itself." in cbom, cbom)
        assertTrue("1 crypto call(s) inside cryptography code" in cbom, cbom)
        assertTrue("CBM-W003" in rec.errText && "could be read" !in rec.errText, rec.errText)
        val readMe = Files.readString(out.resolve("READ-ME-FIRST.txt"))
        assertTrue("LIB-CRYPTO-PROVIDER" in readMe && "LIB-RUNTIME-CALLS-NOT-LISTED" in readMe, readMe)
    }

    @Test
    fun `a known library scanned by itself owns its findings, a bundled copy stays a library`() {
        val own = compile("okhttp3/Hasher" to hasher.second.replace("package com.example.sdk;", "package okhttp3;"))
        val (code, rec, out) = scan("okhttp.jar", jar(own), "--subject-name", "okhttp")
        assertEquals(0, code, rec.errText + rec.out)
        assertFalse(Regex("\"name\"\\s*:\\s*\"OkHttp\"").containsMatchIn(cbom(out)), cbom(out))

        val dependency = aar(jar(compile(other))).add("libs/okhttp-4.jar", jar(own))
        val (_, _, out2) = scan("uses.aar", dependency.build())
        assertTrue("OkHttp" in Files.readString(out2.resolve("internal/report.md")))
    }

    @Test
    fun `unreadable resource values make the scan partial and reduced`() {
        val lib = aar(jar(compile(hasher))).add("res/values/values.xml", "<resources><string name=\"k\">x".toByteArray())
        val (code, rec, out) = scan("values.aar", lib.build())
        assertEquals(4, code, rec.errText + rec.out)
        assertEquals("REDUCED", level(out))
        assertTrue("LIB-VALUES-UNREADABLE" in Files.readString(out.resolve("READ-ME-FIRST.txt")))
    }

    @Test
    fun `asking only for bank forms writes them and nothing is refused`() {
        val (code, rec, out) = scan("f.jar", jar(compile(hasher)), "--format", "csv,xlsx,rbi")
        assertEquals(0, code, rec.errText + rec.out)
        assertFalse("CBM-W012" in rec.errText, rec.errText)
        val written = files(out)
        for (f in listOf("submission/certin-algorithms.csv", "submission/cbom.xlsx", "internal/rbi-annex-iii.csv")) assertTrue(f in written, "$written")
        assertFalse("submission/cbom.cdx.json" in written, "$written")
    }

    @Test
    fun `the CBOM says what was not checked, also for a signed JAR`() {
        val z = ZipBuilder()
        compile(hasher).forEach { (n, b) -> z.add(n, b) }
        z.add("META-INF/KEY.SF", "Signature-Version: 1.0\n".toByteArray())
        val (_, _, out) = scan("signed.jar", z.build())
        val cbom = cbom(out)
        assertTrue("Libraries it needs but does not contain were not checked." in cbom, cbom)
        assertTrue("the JAR's own signature was not checked" in cbom, cbom)
    }

    @Test
    fun `a class that D8 rejects makes the scan partial and is named`() {
        val classes = compile(hasher, "com/example/sdk/Bad" to hasher.second.replace("class Hasher", "class Bad"))
        val name = "com/example/sdk/Bad.class"
        val bad = classes.getValue(name).copyOf()
        // ldc "MD5"; invokestatic #0xFExx: a constant pool index that does not exist (as in JvmToDexTest).
        val ldc = (0 until bad.size - 5).first { bad[it] == 0x12.toByte() && bad[it + 2] == 0xB8.toByte() }
        bad[ldc + 2] = 0xFE.toByte()
        val (code, rec, out) = scan("bad.jar", jar(classes + (name to bad)))
        assertEquals(4, code, rec.errText + rec.out)
        assertEquals("REDUCED", level(out))
        val report = Files.readString(out.resolve("internal/report.md"))
        assertTrue("D8-REJECTED" in report && "Bad.class" in report, report)
    }

    @Test
    fun `an empty classes jar beside a lib jar is noted, and a library without findings says so`() {
        val (code, rec, out) = scan("empty.aar", aar(ZipBuilder().add("META-INF/MANIFEST.MF", "Manifest-Version: 1.0".toByteArray()).build()).add("libs/good.jar", jar(compile(other))).build())
        assertEquals(0, code, rec.errText + rec.out)
        val readMe = Files.readString(out.resolve("READ-ME-FIRST.txt"))
        assertTrue("LIB-EMPTY-CLASSES-JAR" in readMe && "No crypto calls found" in readMe, readMe)
        assertTrue("Not visible in the library file" in readMe, readMe)
    }

    @Test
    fun `rule texts are worded for a library`() {
        val tls = "com/example/sdk/Old" to "package com.example.sdk; public class Old { public Object make() throws Exception { " +
            "return javax.net.ssl.SSLContext.getInstance(\"TLSv1\"); } }"
        val (code, rec, out) = scan("old.jar", jar(compile(tls)))
        assertEquals(0, code, rec.errText + rec.out)
        val report = Files.readString(out.resolve("internal/report.md"))
        assertTrue("This library explicitly asks" in report && "The app explicitly asks" !in report, report)
    }

    @Test
    fun `a shaded libs jar is named by its file, not by what it bundles`() {
        val inner = ZipBuilder()
        compile("com/acme/pay/Pay" to hasher.second.replace("package com.example.sdk; public class Hasher", "package com.acme.pay; public class Pay"))
            .forEach { (n, b) -> inner.add(n, b) }
        inner.add("META-INF/maven/com.google.code.gson/gson/pom.properties", "groupId=com.google.code.gson\nartifactId=gson\nversion=2.10.1\n".toByteArray())
        val (code, rec, out) = scan("shadedlibs.aar", aar(jar(compile(other))).add("libs/pay-7.jar", inner.build()).build())
        assertEquals(0, code, rec.errText + rec.out)
        val cbom = cbom(out)
        assertTrue("\"pay.jar\"" in cbom && "\"gson\"" !in cbom, cbom)
    }

    @Test
    fun `a library is never called complete`() {
        val (code, rec, out) = scan("plain.jar", jar(compile(hasher)))
        assertEquals(0, code, rec.errText + rec.out)
        assertEquals("FULL", level(out))
        assertTrue(Regex("\"aggregate\"\\s*:\\s*\"incomplete\"").containsMatchIn(cbom(out)), cbom(out))
        val readMe = Files.readString(out.resolve("READ-ME-FIRST.txt"))
        val report = Files.readString(out.resolve("internal/report.md"))
        assertTrue("The code is in this library. The scan found no call that uses it." in report, report)
    }

    @Test
    fun `a crypto library's own provider of another name is not a second library`() {
        val inner = "org/bouncycastle/jce/FixedRng" to "package org.bouncycastle.jce; public class FixedRng extends java.security.Provider { " +
            "public FixedRng() { super(\"BCFIPS_FIXED_RNG\", 1.0, \"fixed\"); } }"
        val (code, rec, out) = scan("bc.jar", jar(compile(inner)))
        assertEquals(0, code, rec.errText + rec.out)
        assertFalse("BCFIPS_FIXED_RNG\"" in cbom(out), cbom(out))
    }

    @Test
    fun `an SDK that is mostly shaded BouncyCastle is not BouncyCastle, a pure BouncyCastle jar says so`() {
        val bc = "org/bouncycastle/jce/provider/BouncyCastleProvider" to "package org.bouncycastle.jce.provider; " +
            "public class BouncyCastleProvider extends java.security.Provider { public BouncyCastleProvider() { " +
            "super(\"BC\", 1.87, \"BouncyCastle Security Provider v1.87\"); } " +
            "public byte[] hash(byte[] b) throws Exception { return java.security.MessageDigest.getInstance(\"MD5\").digest(b); } }"
        val more = "org/bouncycastle/util/Two" to "package org.bouncycastle.util; public class Two {}"
        val (code, rec, out) = scan("sdk-bc.jar", jar(compile(bc, more, other)))
        assertEquals(0, code, rec.errText + rec.out)
        val mixed = cbom(out)
        assertTrue(Regex("\"name\"\\s*:\\s*\"Bouncy Castle\",\\s*\"version\"\\s*:\\s*\"1.87\"").containsMatchIn(mixed), mixed)
        assertFalse("All classes of this file" in mixed, mixed)

        val (_, _, out2) = scan("pure-bc.jar", jar(compile(bc, more)))
        val note = "All classes of this file belong to the known library Bouncy Castle 1.87; its findings are listed as this library's own."
        assertTrue(note in cbom(out2), cbom(out2))
    }

    @Test
    fun `app-only options are ignored with a warning`() {
        val (code, rec, out) = scan("o.jar", jar(compile(hasher)), "--subject-packages", "com.example", "--force-anomalous")
        assertEquals(0, code, rec.errText + rec.out)
        assertTrue("CBM-W012" in rec.errText && "--subject-packages" in rec.errText, rec.errText)
        assertFalse("hostAppId" in cbom(out))
    }

    @Test
    fun `a bundled libs jar is a library of its own, the rest is the SDK`() {
        val helper = compile("org/acme/Helper" to hasher.second.replace("package com.example.sdk; public class Hasher", "package org.acme; public class Helper").replace("MD5", "SHA-1"))
        val (code, rec, out) = scan("two.aar", aar(jar(compile(hasher))).add("libs/helper-2.jar", jar(helper)).build())
        assertEquals(0, code, rec.errText + rec.out)
        val report = Files.readString(out.resolve("internal/report.md"))
        // The version in the file name is not part of the owner's name.
        assertTrue("helper.jar" in report && "com.example.sdk" in report, report)
    }

    @Test
    fun `one and four jobs give the same files`() {
        val bytes = aar(jar(compile(hasher, other))).add("jni/arm64-v8a/libkeys.so", ElfBuilder().rodata("hello").build()).build()
        val input = Files.write(dir.resolve("j.aar"), bytes)
        val outs = listOf("1", "4").map { jobs ->
            val out = dir.resolve("jobs$jobs")
            val (code, rec) = CliFx.real(dir, "scan", input.toString(), "-o", out.toString(), "--jobs", jobs, "--reproducible", "--as-of", "2027-04-16")
            assertEquals(0, code, rec.errText + rec.out)
            out
        }
        val names = files(outs[0]).filter { !it.endsWith(".log") }
        assertEquals(names, files(outs[1]).filter { !it.endsWith(".log") })
        names.filter { it != "internal/summary.json" }.forEach {
            assertEquals(Files.readString(outs[0].resolve(it)), Files.readString(outs[1].resolve(it)), it)
        }
    }
}
