package dev.cbomatic.cli

import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.ZipBuilder
import java.io.ByteArrayInputStream
import java.nio.file.Files
import java.nio.file.Path
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPrivateKey
import java.util.zip.ZipInputStream
import javax.tools.ToolProvider
import kotlin.io.path.isRegularFile
import kotlin.io.path.name
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** F02m: an app with a private RSA key inside never reads as "no urgent fix" in the files a bank gets. */
class RsaShippedKeyTest {
    @TempDir
    lateinit var dir: Path

    private fun private(bits: Int = 2048) = CertBuilder.pem("PRIVATE KEY", CertBuilder.rsa(bits).private.encoded)

    private fun public(bits: Int) = CertBuilder.pem("PUBLIC KEY", CertBuilder.rsa(bits).public.encoded)

    /** A PKCS#8 `EncryptedPrivateKeyInfo` (PBES2): nothing says what key is inside. */
    private fun encrypted(): String {
        val head = intArrayOf(0x30, 0x3F, 0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D, 0x04, 0x30)
        return CertBuilder.pem("ENCRYPTED PRIVATE KEY", ByteArray(head.size) { head[it].toByte() } + ByteArray(48) { it.toByte() })
    }

    /** A legacy OpenSSL key with a password: only the label names the type, so it has no public hash. */
    private fun legacy(type: String) = CertBuilder.pem("$type PRIVATE KEY", ByteArray(64) { it.toByte() })
        .replaceFirst("-----\n", "-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n")

    private fun scan(vararg assets: Pair<String, String>, policy: Path? = null, dex: ByteArray? = null, more: List<String> = emptyList()): Map<String, String> {
        val apk: ZipBuilder = BaseApp.apk()
        assets.forEach { (n, text) -> apk.add("assets/$n", text.toByteArray()) }
        // ART stops at the gap before classes5.dex, so what is only there is a capability.
        if (dex != null) apk.add("classes5.dex", dex)
        val extra = if (policy != null) listOf("--policy", policy.toString()) else emptyList()
        return outputs(Files.write(dir.resolve("app.apk"), apk.build()), extra + more)
    }

    private fun scanJar(body: String): Map<String, String> {
        val work = Files.createTempDirectory(dir, "javac")
        val source = Files.writeString(Files.createDirectories(work.resolve("src/t")).resolve("Keys.java"), "package t; public class Keys { $body }")
        val classes = work.resolve("out")
        check(ToolProvider.getSystemJavaCompiler().run(null, null, null, "--release", "17", "-d", classes.toString(), source.toString()) == 0)
        val jar = ZipBuilder().add("t/Keys.class", Files.readAllBytes(classes.resolve("t/Keys.class")))
        return outputs(Files.write(dir.resolve("lib.jar"), jar.build()), emptyList())
    }

    /** Every text output by its file name; the sheets of the workbook are one text. */
    private fun outputs(input: Path, extra: List<String>): Map<String, String> {
        val out = dir.resolve("out")
        val args = listOf("scan", input.toString(), "-o", out.toString(), "--format", "all,xlsx,rbi", "--force") + extra
        val (code, rec) = CliFx.real(dir, *args.toTypedArray())
        assertTrue(code == 0 || code == 4 || code == 5, "$code " + rec.errText + rec.out)
        return Files.walk(out).use { w -> w.filter { it.isRegularFile() }.toList() }.associate { f ->
            val text = if (f.name.endsWith(".xlsx")) sheets(Files.readAllBytes(f)) else Files.readString(f)
            f.name to text.replace("\\", "").replace("&#39;", "'").replace("&apos;", "'").replace("&#58;", ":")
        }
    }

    private fun sheets(bytes: ByteArray): String = ZipInputStream(ByteArrayInputStream(bytes)).use { z ->
        generateSequence { z.nextEntry }.joinToString("\n") { z.readBytes().decodeToString() }
    }

    private fun Map<String, String>.lines(file: String, part: String) = getValue(file).lines().filter { part in it }

    private fun rsaKeys(n: Int) = "RSA private keys shipped in this file: at least $n. Anyone with the file can copy them, " +
        "and a password may not protect them: remove them and replace the key pairs now."

    private fun unknownKeys(n: Int) = "Private keys of unknown type shipped in this file: at least $n; they may be RSA. " +
        "Anyone with the file can copy them: remove them and replace the key pairs now."

    private val keyRow = "PRIVATE KEY IN THE FILE: replace it now"
    private val unknownRow = "PRIVATE KEY IN THE FILE, may be RSA: replace it now"
    private val sizeNote = "a private key of this size is in the file, see the row of the key"
    private val limited = "RSA marked fine today needs a migration plan, not an urgent fix, unless its private key is in this file."
    private val unlimited = "Such RSA needs a migration plan, not an urgent fix."
    private val fine = "FINE TODAY, quantum-vulnerable"

    private val withSentence = listOf(
        "submission.html", "certin-algorithms.csv", "sbi-appendix-t.csv", "rbi-annex-v.csv", "cbom.xlsx",
        "report.md", "report.html", "READ-ME-FIRST.txt",
    )
    private val withKeyRow = listOf("submission.html", "certin-keys.csv", "cbom.xlsx", "rbi-annex-iii.csv", "findings.csv")
    private val withSizeNote = listOf("submission.html", "rbi-annex-iii.csv", "findings.csv", "report.md", "report.html")

    /** One line for each file that lacks [part], so that one run shows every bank file. */
    private fun Map<String, String>.lacking(files: List<String>, part: String): List<String> =
        files.filter { part !in get(it).orEmpty() }.map { "$it lacks: $part" }

    private fun Map<String, String>.having(files: Collection<String>, vararg parts: String): List<String> =
        files.flatMap { f -> parts.filter { it in get(f).orEmpty() }.map { "$f has: $it" } }

    private fun none(problems: List<String>) = assertEquals("", problems.joinToString("\n"))

    /** Every bank file for [rsa] shipped RSA keys, with the count sentence. */
    private fun rsaProblems(all: Map<String, String>, rsa: Int): List<String> =
        all.lacking(withSentence, rsaKeys(rsa) + " RSA in this file: ") + all.lacking(withSentence, limited) +
            all.having(all.keys, unlimited) + all.lacking(listOf("rbi-annex-iii.csv"), rsaKeys(rsa)) +
            all.lacking(withKeyRow, keyRow) + all.lacking(withSizeNote, sizeNote)

    private fun rsaRows(all: Map<String, String>) = all.lines("findings.csv", "QV-RSA").associate { it.split(',')[1] to it }

    @Test
    fun `a 2048-bit private key, the only RSA, is in every bank file`() {
        val all = scan("key.pem" to private())
        val row = all.lines("findings.csv", "FIND-PRIVKEY-SHIPPED").single()
        val table = all.getValue("submission.html").substringAfter("RSA today</h3>").substringBefore("</table>")
        none(
            rsaProblems(all, 1) + listOfNotNull(
                "findings.csv key row: $row".takeIf { keyRow !in row || "see the algorithm row" in row },
                "findings.csv algorithm row".takeIf { "$fine; $sizeNote" !in rsaRows(all).getValue("RSA-2048") },
                "submission.html table: $table".takeIf { "$fine; $sizeNote" !in table },
            ),
        )
    }

    @Test
    fun `weak and fine RSA beside the key keep their own values`() {
        val all = scan("key.pem" to private(), "weak.pem" to public(1024), "fine.pem" to public(3072))
        val rows = rsaRows(all)
        none(
            rsaProblems(all, 1) + listOfNotNull(
                "RSA-2048 $rows".takeIf { "$fine; $sizeNote" !in rows.getValue("RSA-2048") },
                "RSA-1024 $rows".takeIf { "WEAK TODAY" !in rows.getValue("RSA-1024") || sizeNote in rows.getValue("RSA-1024") },
                "RSA-3072 $rows".takeIf { fine !in rows.getValue("RSA-3072") || sizeNote in rows.getValue("RSA-3072") },
            ),
        )
    }

    @Test
    fun `a 1024-bit private key says both`() {
        val all = scan("key.pem" to private(1024))
        val row = rsaRows(all).getValue("RSA-1024")
        none(rsaProblems(all, 1) + listOfNotNull(row.takeIf { "WEAK TODAY; $sizeNote" !in row }))
    }

    @Test
    fun `constant keys that share one asset mark the row of each size`() {
        val spec = listOf(1024, 3072).map { bits ->
            val key = CertBuilder.rsa(bits).private as RSAPrivateKey
            "public Object f$bits() throws Exception { return java.security.KeyFactory.getInstance(\"RSA\").generatePrivate(" +
                "new java.security.spec.RSAPrivateKeySpec(new java.math.BigInteger(\"${key.modulus.toString(16)}\", 16), " +
                "new java.math.BigInteger(\"${key.privateExponent.toString(16)}\", 16))); }"
        }
        val all = scanJar(spec.joinToString(" "))
        val rows = rsaRows(all)
        none(listOf("RSA-1024", "RSA-3072").filter { sizeNote !in rows[it].orEmpty() }.map { "findings.csv $it: $rows" })
    }

    @Test
    fun `a private key from constant CRT numbers is in the bank files`() {
        val k = CertBuilder.rsa(2048).private as RSAPrivateCrtKey
        val numbers = listOf(k.modulus, k.publicExponent, k.privateExponent, k.primeP, k.primeQ, k.primeExponentP, k.primeExponentQ, k.crtCoefficient)
            .joinToString { "new java.math.BigInteger(\"${it.toString(16)}\", 16)" }
        val all = scanJar(
            "public Object f() throws Exception { return java.security.KeyFactory.getInstance(\"RSA\")" +
                ".generatePrivate(new java.security.spec.RSAPrivateCrtKeySpec($numbers)); }",
        )
        none(
            all.lacking(withSentence, rsaKeys(1)) + all.lacking(withKeyRow, keyRow) +
                all.lacking(listOf("findings.csv"), "FIND-PRIVKEY-SHIPPED") + all.having(all.keys, unlimited),
        )
    }

    @Test
    fun `an encrypted key of unknown type is counted as maybe RSA`() {
        val all = scan("enc.pem" to encrypted(), "pub.pem" to public(2048))
        none(
            all.lacking(withSentence, unknownKeys(1) + " RSA in this file: ") + all.lacking(withSentence, limited) +
                all.having(all.keys, unlimited, sizeNote, "RSA private keys shipped") +
                all.lacking(listOf("rbi-annex-iii.csv"), unknownKeys(1)) + all.lacking(withKeyRow, unknownRow),
        )
    }

    @Test
    fun `an encrypted key is said also where no RSA is listed`() {
        val all = scan("enc.pem" to encrypted())
        none(all.lacking(withSentence + "rbi-annex-iii.csv", unknownKeys(1)) + all.lacking(withKeyRow, unknownRow))
    }

    @Test
    fun `an RSA key and an unknown one are both counted`() {
        val all = scan("enc.pem" to encrypted(), "key.pem" to private())
        none(all.lacking(withSentence, rsaKeys(1) + " " + unknownKeys(1) + " RSA in this file: ") + all.lacking(withKeyRow, unknownRow))
    }

    @Test
    fun `an unknown key that shares the asset of an encrypted EC key is still said`() {
        val all = scan("enc.pem" to encrypted(), "ec.pem" to legacy("EC"), "pub.pem" to public(2048))
        none(
            all.lacking(withSentence, unknownKeys(1) + " RSA in this file: ") + all.lacking(withSentence, limited) +
                all.having(all.keys, unlimited, "RSA private keys shipped") + all.lacking(withKeyRow, unknownRow),
        )
    }

    @Test
    fun `an unknown key that shares the asset of an encrypted RSA key is said beside it`() {
        val all = scan("enc.pem" to encrypted(), "rsa.pem" to legacy("RSA"))
        none(
            all.lacking(withSentence, rsaKeys(1) + " " + unknownKeys(1)) + all.having(all.keys, unlimited) +
                all.lacking(withKeyRow, keyRow),
        )
    }

    @Test
    fun `an encrypted EC key alone is never called maybe RSA`() {
        val all = scan("ec.pem" to legacy("EC"), "pub.pem" to public(2048))
        none(all.having(all.keys, "may be RSA", "RSA private keys shipped") + all.lacking(withSentence, unlimited))
    }

    @Test
    fun `a key text that is only a capability is not counted`() {
        val literal = private().replace("\r", "").replace("\n", "\\n")
        val decoy = DexBuilder.dex(DexBuilder.cls("Lcom/evil/Decoy;", "\n        const-string v0, \"$literal\"\n        return-void"))
        val words = arrayOf("shipped in this file", keyRow, unknownRow, sizeNote, limited)
        for (more in listOf(emptyList(), listOf("--include-capabilities"))) {
            val all = scan("pub.pem" to public(2048), dex = decoy, more = more)
            none(all.having(all.keys, *words) + all.lacking(withSentence, unlimited))
            if (more.isNotEmpty()) assertTrue("-private-key" in all.getValue("cbom.cdx.json"), "the key text was not read")
        }
    }

    @Test
    fun `without a private key the texts stay`() {
        val all = scan("pub.pem" to public(2048))
        none(all.lacking(withSentence, unlimited) + all.having(all.keys, "shipped in this file", keyRow, unknownRow, sizeNote, limited))
    }

    @Test
    fun `a rule pack without the finding says the same`() {
        val pack = javaClass.classLoader.getResource("cbomatic/policy/default.yaml")!!.readText()
        val start = pack.indexOf("  - id: FIND-PRIVKEY-SHIPPED")
        val own = pack.removeRange(start, pack.indexOf("  - id: ", start + 10))
        val all = scan("key.pem" to private(), policy = Files.writeString(dir.resolve("own.yaml"), own))
        none(
            all.lacking(withSentence, rsaKeys(1)) + all.lacking(listOf("certin-keys.csv"), keyRow) +
                all.lines("findings.csv", "FIND-PRIVKEY-SHIPPED"),
        )
    }
}
