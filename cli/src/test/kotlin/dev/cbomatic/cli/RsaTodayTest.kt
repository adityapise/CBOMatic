package dev.cbomatic.cli

import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipInputStream
import javax.tools.ToolProvider
import kotlin.io.path.extension
import kotlin.io.path.invariantSeparatorsPathString
import kotlin.io.path.isRegularFile
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** F02b: every output says what RSA means today. */
class RsaTodayTest {
    @TempDir
    lateinit var dir: Path

    private fun scan(vararg classes: Pair<String, String>, full: Boolean = false) {
        val work = Files.createTempDirectory(dir, "javac")
        val files = classes.map { (name, body) ->
            val f = work.resolve("src/t/$name.java")
            Files.createDirectories(f.parent)
            Files.writeString(f, "package t; import java.security.*; import javax.crypto.*; public class $name { $body }").toString()
        }
        val out = work.resolve("out")
        check(ToolProvider.getSystemJavaCompiler().run(null, null, null, "--release", "17", "-d", out.toString(), *files.toTypedArray()) == 0)
        val z = ZipBuilder()
        Files.walk(out).use { w -> w.filter { it.extension == "class" }.toList() }
            .associate { out.relativize(it).invariantSeparatorsPathString to Files.readAllBytes(it) }.toSortedMap().forEach { (n, b) -> z.add(n, b) }
        val input = Files.write(dir.resolve("lib.jar"), z.build())
        val extra = if (full) arrayOf("--submission-columns", "full") else emptyArray()
        val (code, rec) = CliFx.real(dir, "scan", input.toString(), "-o", dir.resolve("out").toString(), "--format", "all,rbi", "--force", *extra, launcher = OpenLibraryScan)
        assertTrue(code == 0 || code == 4 || code == 5, "$code " + rec.errText + rec.out)
    }

    private fun read(file: String): String = Files.readString(dir.resolve("out").resolve(file))

    /** `asset name|rule ID` to the "RSA today" cell. */
    private fun rows(): Map<String, String> = read("internal/findings.csv").lines().filter { it.startsWith("alg:") }.associate { line ->
        val cells = Regex("(?<=^|,)(\"(?:[^\"]|\"\")*\"|[^,]*)").findAll(line).map { it.value.trim('"') }.toList()
        "${cells[1]}|${cells[7]}" to cells[4]
    }

    private fun sizes(statement: String) = "public Object f(boolean b) throws Exception { KeyPairGenerator k = KeyPairGenerator.getInstance(\"RSA\"); " +
        "$statement return k.generateKeyPair(); }"

    private fun cipher(transformation: String, mode: String, data: String = "d", more: String = "") =
        "public byte[] f(int m, PublicKey k, byte[] d$more) throws Exception { Cipher c = Cipher.getInstance(\"$transformation\"); c.init($mode, k); return c.doFinal($data); }"

    private val fine = "FINE TODAY, quantum-vulnerable"

    @Test
    fun `each value, and the row of a check says to check beside a weak place`() {
        scan(
            "Good" to sizes("k.initialize(3072);"),
            "Short" to sizes("k.initialize(1024);"),
            "Either" to sizes("k.initialize(b ? 1024 : 2048);"),
            "Text" to cipher("RSA/ECB/NoPadding", "1", "s.getBytes()", ", String s"),
            "Bytes" to cipher("RSA/ECB/NoPadding", "1"),
            "Open" to cipher("RSA/ECB/PKCS1Padding", "m"),
            "Plain" to sizes(""),
        )
        val rows = rows()
        assertEquals(fine, rows["RSA-3072|QV-RSA"], rows.toString())
        assertEquals("WEAK TODAY", rows["RSA-1024|WEAK-RSA-LT2048"], rows.toString())
        assertEquals("WEAK TODAY", rows["RSA-1024|QV-RSA"], rows.toString())
        assertEquals("CHECK: could be weak", rows["RSA (1024 or 2048)|QV-RSA"], rows.toString())
        assertTrue(rows.any { it.key.endsWith("|WEAK-RSA-RAW") && it.value == "WEAK TODAY" }, rows.toString())
        assertTrue(rows.any { it.key.endsWith("|CHECK-RSA-RAW") && it.value == "CHECK: could be weak" }, rows.toString())
        assertTrue(rows.any { it.key == "RSA-PKCS1-1.5|QV-RSA" && it.value == "NOT DETERMINED: use" }, rows.toString())

        val report = read("internal/report.md").replace("\\", "")
        val sentence = "RSA in this file: 2 weak today, 0 weak but only stored in bundled code, 1 to check, 2 not determined, 1 fine today. " +
            "'Fine today' means RSA of 2048 bits or more where no rule found a weak padding or hash in use. A key size alone does not show " +
            "the padding. A certificate's own SHA-1 or MD5 self-signature does not count: nothing relies on it. Such RSA needs a migration plan, " +
            "not an urgent fix."
        for (file in listOf("internal/report.md", "internal/report.html", "submission/submission.html", "READ-ME-FIRST.txt", "submission/sbi-appendix-t.csv")) {
            assertTrue(sentence in read(file).replace("\\", "").replace("&#39;", "'").replace("&apos;", "'"), "$file\n${read(file).take(3000)}")
        }
        assertTrue("\"CHECK\": 1" in read("internal/summary.json") && "cbomatic:rsaToday" in read("submission/cbom.cdx.json"))
        for (file in listOf("submission/sbi-appendix-t.csv", "submission/certin-algorithms.csv", "submission/submission.html")) {
            assertTrue("To check, not proven weak and not proven safe" in read(file), file)
        }
        // Two entries are named RSA, so the one to check says which it is, and the table says why an entry is weak.
        assertTrue("RSA (raw call)" in read("submission/certin-algorithms.csv"), read("submission/certin-algorithms.csv"))
        val html = read("submission/submission.html")
        assertTrue("WEAK TODAY: key below 2048 bits" in html && "WEAK TODAY: encryption without padding" in html, html)
        // The use of the PKCS1 cipher is not known, and the report says where.
        assertTrue("The scan could not see whether this place encrypts." in report && "Use not known at: " in report, report)
        assertTrue("Use not known at: " in read("internal/findings.csv"))
        assertTrue("The scan could not read the key size." in report, report)
        // "Not a weakness today" is said of the fine entry only.
        val future = report.lines().filter { "`QV-RSA`" in it.replace("QV-RSA on", "`QV-RSA` on") && "not a weakness today" in it && " on asset " in it }
        assertTrue(future.isNotEmpty() && future.all { "RSA-3072" in it }, future.toString())
        val top = report.substringAfter("Top 5 actions").substringBefore("Dated deadlines").lines().filter { "RSA" in it }
        assertTrue(top.isNotEmpty() && top.all { "Found at: " in it }, top.toString())
    }

    @Test
    fun `full columns of a weak entry show only the places that prove it`() {
        scan("Encrypts" to cipher("RSA/ECB/PKCS1Padding", "1"), "Decrypts" to cipher("RSA/ECB/PKCS1Padding", "2"), full = true)
        val row = read("submission/certin-algorithms.csv").lines().single { "WEAK-RSA-PKCS1V15-ENC" in it }
        assertTrue("Encrypts" in row && "Decrypts" !in row, row)
        assertTrue("Decrypts" in read("internal/findings.csv"))
    }

    @Test
    fun `several sizes that were all read carry no F2`() {
        scan("Either" to sizes("k.initialize(b ? 1024 : 2048);"))
        val row = read("submission/certin-algorithms.csv").lines().single { it.startsWith("RSA (1024 or 2048)") }
        assertTrue("not determined (more than one possible key size)" in row && "not determined [F2]" !in row, row)
    }

    @Test
    fun `RSA of 2048 bits or more is never called weak and carries no CWE`() {
        scan("Good" to sizes("k.initialize(b ? 2048 : 4096);"), "Big" to sizes("k.initialize(3072);"), full = true)
        assertTrue(rows().values.all { it == fine }, rows().toString())
        val allowed = listOf("not a weakness today", "where no rule found a weak padding or hash in use", "0 weak today", "0 weak but only stored in bundled code")
        val files = Files.walk(dir.resolve("out")).use { w -> w.filter { it.isRegularFile() }.toList() }
        for (f in files) {
            val texts = if (f.extension == "xlsx") unzip(Files.readAllBytes(f)) else listOf(Files.readString(f))
            for (line in texts.flatMap { it.split("\n", "</tr>", "</li>", "</p>") }) {
                assertTrue("CWE-327" !in line && "insecure" !in line.lowercase(), "$f $line")
                if ("RSA" !in line) continue
                // The RBI answer on weak algorithms is about the whole file and says that no asset is.
                val rest = allowed.fold(line.lowercase()) { s, a -> s.replace(a, "") }.replace("no asset rated weak by cbomatic's rules (weak_now)", "")
                assertTrue("weak" !in rest && "cwe-" !in rest, "$f $line")
            }
        }
    }

    @Test
    fun `RSA without a size is never called fine`() {
        scan("Signs" to "public byte[] f(PrivateKey k) throws Exception { Signature s = Signature.getInstance(\"SHA256withRSA\"); s.initSign(k); return s.sign(); }")
        assertEquals(setOf("NOT DETERMINED: key size"), rows().values.toSet())
        for (file in listOf("internal/report.md", "internal/findings.csv", "submission/cbom.cdx.json", "submission/submission.html")) {
            assertTrue("FINE TODAY" !in read(file) && "not a weakness today" !in read(file), file)
        }
        assertTrue("0 fine today" in read("READ-ME-FIRST.txt"))
    }

    private fun unzip(bytes: ByteArray): List<String> = ZipInputStream(bytes.inputStream()).use { z ->
        generateSequence { z.nextEntry }.map { z.readBytes().decodeToString() }.toList()
    }
}
