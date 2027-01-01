package dev.cbomatic.cli

import dev.cbomatic.fixtures.ZipBuilder
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.outputs.csv.StrictCsv
import java.nio.file.Files
import java.nio.file.Path
import javax.tools.ToolProvider
import kotlin.io.path.extension
import kotlin.io.path.invariantSeparatorsPathString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** C18: a JAR or APK that uses `javax.crypto.KEM` and names TLS groups shows both; the CBOM is validated by [CliFx]. */
class PostQuantumApiScanTest {
    @TempDir
    lateinit var dir: Path

    private val source = """
        package t;
        import javax.crypto.KEM;
        import javax.net.ssl.*;
        import java.security.*;
        public class Pq {
            public Object wrap(PublicKey k) throws Exception { KEM kem = KEM.getInstance("ML-KEM"); return kem.newEncapsulator(k).encapsulate(); }
            public Object open(PrivateKey k, byte[] c) throws Exception { return KEM.getInstance("ML-KEM").newDecapsulator(k).decapsulate(c); }
            public void hybrid(SSLParameters p) { p.setNamedGroups(new String[] {"X25519MLKEM768", "x25519"}); }
            public void pure(SSLParameters p) { p.setNamedGroups(new String[] {"MLKEM768"}); }
            public void classic(SSLParameters p) { p.setNamedGroups(new String[] {"SECP384R1"}); }
            public void own(SSLParameters p) { p.setNamedGroups(new String[] {"SECP256R1", "<b>own</b>"}); }
            public void later(SSLParameters p, String g) { p.setNamedGroups(new String[] {g}); }
            public void reset(SSLParameters p) { p.setNamedGroups(null); }
            public Object plain() throws Exception { return SSLContext.getInstance("TLS"); }
        }
    """.trimIndent()

    private val long = "L".repeat(3900)
    private val tooLong = "M".repeat(4096)

    /**
     * Eleven names that sort before the hybrid group, a 3,900 character name, a formula, control and bidi characters;
     * and a 4 KB name, longer than the text the analyzer follows.
     */
    private val hostile = """
        package t;
        import javax.net.ssl.SSLParameters;
        public class Pq {
            public void groups(SSLParameters p) {
                p.setNamedGroups(new String[] {"=cmd", "+1", "-2", "@x", "A1", "A2", "A3", "A4", "A5", "A6", "$long", "B\u001B[31m", "C\u202Egnp", "X25519MLKEM768"});
            }
            public void huge(SSLParameters p) { p.setNamedGroups(new String[] {"X25519MLKEM768", "$tooLong"}); }
        }
    """.trimIndent()

    private fun jar(code: String): ByteArray {
        val file = dir.resolve("src/t/Pq.java")
        Files.createDirectories(file.parent)
        Files.writeString(file, code)
        val out = dir.resolve("classes")
        check(ToolProvider.getSystemJavaCompiler().run(null, null, null, "--release", "21", "-d", out.toString(), file.toString()) == 0) { "javac failed" }
        val z = ZipBuilder()
        Files.walk(out).use { walk -> walk.filter { it.extension == "class" }.toList() }
            .associate { out.relativize(it).invariantSeparatorsPathString to Files.readAllBytes(it) }
            .toSortedMap().forEach { (n, b) -> z.add(n, b) }
        return z.build()
    }

    /** `KEM`, a pure ML-KEM group list and a list from a method: what an app would hold. */
    private fun apk(): ByteArray {
        val body = """
            const-string v0, "ML-KEM"
            invoke-static {v0}, Ljavax/crypto/KEM;->getInstance(Ljava/lang/String;)Ljavax/crypto/KEM;
            const/4 v3, 0
            const/4 v1, 1
            new-array v1, v1, [Ljava/lang/String;
            const/4 v2, 0
            const-string v0, "MLKEM768"
            aput-object v0, v1, v2
            invoke-virtual {v3, v1}, Ljavax/net/ssl/SSLParameters;->setNamedGroups([Ljava/lang/String;)V
            invoke-static {}, Lcom/example/bank/Pq;->g()[Ljava/lang/String;
            move-result-object v1
            invoke-virtual {v3, v1}, Ljavax/net/ssl/SSLParameters;->setNamedGroups([Ljava/lang/String;)V
            return-void"""
        return BaseApp.apk().add("classes2.dex", DexBuilder.dex(DexBuilder.cls("Lcom/example/bank/Pq;", body))).build()
    }

    private class Scanned(val out: Path) {
        private val table = StrictCsv.parse(Files.readAllBytes(out.resolve("internal/findings.csv")))
        private val at = table.indexOfFirst { "Rule ID" in it }
        val rows: List<Map<String, String>> = table.drop(at + 1).filter { it.size == table[at].size }.map { table[at].zip(it).toMap() }

        fun protocol(name: String): Map<String, String> = rows.single { it["bomRef"]!!.startsWith("proto:") && it["Asset name"] == name }
        fun groups(list: String) = protocol("TLS (groups set by the code: $list)")
        fun text(file: String): String = Files.walk(out).use { w -> w.filter { it.fileName.toString() == file }.toList() }.single().let(Files::readString)
        fun all(): String = Files.walk(out).use { w -> w.filter { Files.isRegularFile(it) && it.extension != "xlsx" }.toList() }.joinToString("") { Files.readString(it) }
    }

    private fun scan(name: String, bytes: ByteArray): Scanned {
        val input = Files.write(dir.resolve(name), bytes)
        val out = dir.resolve("out")
        val (code, rec) = CliFx.real(dir, "scan", input.toString(), "-o", out.toString(), "--format", "all,rbi", "--force")
        assertTrue(code == 0 || code == 4 || code == 5, "$code " + rec.errText + rec.out)
        return Scanned(out)
    }

    private fun assertStatus(status: String, rule: String, row: Map<String, String>) =
        assertEquals(status to rule, row["Status"] to row["Rule ID"], row.toString())

    @Test
    fun `ML-KEM and the named groups are listed with the status the list allows`() {
        val s = scan("lib.jar", jar(source))

        val kem = s.rows.single { it["Asset name"] == "ML-KEM" }
        assertStatus("PQC", "PQC-MLKEM", kem)

        assertStatus("HYBRID", "HYB-TLS-GROUPS", s.groups("X25519MLKEM768, x25519"))
        assertStatus("PQC", "PQC-TLS-GROUPS", s.groups("MLKEM768"))
        assertStatus("QUANTUM_VULNERABLE", "QV-TLS-GROUPS", s.groups("secp384r1"))
        assertEquals("vendor-plan", s.groups("secp384r1")["Vendor action"])
        assertTrue("No PQC option" !in s.all() && "Classical TLS key exchange" !in s.all())
        assertStatus("UNKNOWN", "TLS-GROUPS-UNKNOWN", s.groups("secp256r1, <b>own</b>"))
        assertStatus("UNKNOWN", "TLS-GROUPS-UNKNOWN", s.groups("not determined"))
        assertStatus("QUANTUM_VULNERABLE", "QV-TLS-KEX", s.protocol("TLS"))

        val cbom = s.text("cbom.cdx.json")
        for (text in listOf("X25519MLKEM768", "secp256r1", "encapsulate", "decapsulate", "cbomatic:tlsGroups")) assertTrue(text in cbom, text)
        assertEquals(5, Regex("\"name\": ?\"TLS \\(groups set by the code").findAll(cbom).count(), "one asset per list")
        val report = s.text("report.md")
        assertTrue("X25519MLKEM768, x25519" in report && "HYB-TLS-GROUPS" in report && "TLS-GROUPS-UNKNOWN" in report, report)
        val html = Files.walk(s.out).use { w -> w.filter { it.extension == "html" }.toList() }.joinToString("") { Files.readString(it) }
        assertTrue("<b>own</b>" !in html, "a name from the code is escaped")
        // In a Markdown code span the text is shown as it is; outside one it must not appear.
        assertEquals(emptyList(), report.lines().filter { "<b>own</b>" in it.replace(Regex("`[^`]*`"), "") }, "a name from the code is escaped in the report")
    }

    @Test
    fun `an APK shows ML-KEM, a pure ML-KEM group list and a run-time list`() {
        val s = scan("app.apk", apk())
        assertStatus("PQC", "PQC-MLKEM", s.rows.single { it["Asset name"] == "ML-KEM" })
        assertStatus("PQC", "PQC-TLS-GROUPS", s.groups("MLKEM768"))
        assertStatus("UNKNOWN", "TLS-GROUPS-UNKNOWN", s.groups("not determined"))
    }

    @Test
    fun `hostile group names are cut and escaped, and cannot hide the hybrid group`() {
        val s = scan("lib.jar", jar(hostile))
        val row = requireNotNull(s.rows.singleOrNull { it["Rule ID"] == "HYB-TLS-GROUPS" }) { s.rows.joinToString("\n") { r -> "${r["bomRef"]} ${r["Rule ID"]} ${r["Asset name"]?.take(200)}" } }
        val name = row["Asset name"]!!
        assertTrue(name.startsWith("TLS (groups set by the code: X25519MLKEM768, "), name)
        assertTrue("L".repeat(41) !in name, name)
        assertEquals("HYBRID", row["Status"])
        assertStatus("UNKNOWN", "TLS-GROUPS-UNKNOWN", s.groups("not determined"))
        val all = s.all()
        for (c in listOf('\u001B', '\u202E')) assertTrue(c !in all, "U+%04X is written raw".format(c.code))
        assertTrue(s.rows.none { r -> r.values.any { it.startsWith("=cmd") } })
        assertTrue("=cmd" in s.text("cbom.cdx.json"))
        assertTrue("X25519MLKEM768" in s.text("report.md"))
    }
}
