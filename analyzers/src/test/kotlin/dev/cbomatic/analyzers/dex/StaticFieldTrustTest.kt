package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.dex.Track.CIPHER
import dev.cbomatic.analyzers.dex.Track.arg
import dev.cbomatic.analyzers.dex.Track.c
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.fixtures.android.DexBuilder
import kotlin.test.Test
import kotlin.test.assertEquals

/** C08: a static field is a constant only when no code that was not read can overwrite it. */
class StaticFieldTrustTest {
    private val alg = "Lcom/bank/Cfg;->ALG:Ljava/lang/String;"

    private val user = DexBuilder.cls(
        "Lcom/bank/Use;",
        body = "sget-object v0, $alg\n${Track.GET_CIPHER}\nreturn-void",
    )

    /** `Cfg.ALG` with [flags], set by `static_values` or by one store in `<clinit>`. */
    private fun cfg(flags: String, clinit: Boolean) = """
        .class public Lcom/bank/Cfg;
        .super Ljava/lang/Object;
        .field $flags ALG:Ljava/lang/String;${if (clinit) "" else " = \"DES\""}
        ${if (clinit) ".method static constructor <clinit>()V\n.registers 2\nconst-string v0, \"DES\"\nsput-object v0, $alg\nreturn-void\n.end method" else ""}
    """

    private fun writer(field: String) = DexBuilder.cls("Lcom/bank/Writer;", body = "const-string v0, \"AES\"\nsput-object v0, $field\nreturn-void")

    private val sub = DexBuilder.cls("Lcom/bank/Sub;", superName = "Lcom/bank/Cfg;")

    /** The algorithm of the one `Cipher.getInstance` call, as the analyzer reports it for these files. */
    private fun analyzed(vararg files: Pair<String, ByteArray>): ArgValue =
        DexTestSupport.runAll(DexTestSupport.apk(files.toMap())).values.flatMap { it.result.findings }
            .filterIsInstance<AlgorithmUse>().single { it.sinkApi.contains("Cipher") }.rawAlgorithm

    private fun indexed(bytes: ByteArray) = arg(DexIndexer.build(bytes, "classes.dex", soleDex = true).callSites, CIPHER, "getInstance", 0)

    @Test
    fun `with two DEX files a public static that another file writes is not a constant`() {
        for (clinit in listOf(false, true)) {
            val found = analyzed("classes.dex" to DexBuilder.dex(cfg("public static", clinit), user), "classes2.dex" to DexBuilder.dex(writer(alg)))
            assertEquals(ArgValue.Runtime, found, "clinit=$clinit")
        }
    }

    @Test
    fun `a DEX file outside the chain also counts as a second file`() {
        val found = analyzed("classes.dex" to DexBuilder.dex(cfg("public static", false), user), "assets/extra.dex" to DexBuilder.dex(writer(alg)))
        assertEquals(ArgValue.Runtime, found)
    }

    @Test
    fun `with two DEX files a final or private static stays a constant`() {
        for (flags in listOf("public static final", "private static")) {
            for (clinit in listOf(false, true)) {
                val found = analyzed("classes.dex" to DexBuilder.dex(cfg(flags, clinit), user), "classes2.dex" to DexTestSupport.dex("Lcom/bank/B;"))
                assertEquals(c("DES"), found, "$flags clinit=$clinit")
            }
        }
    }

    @Test
    fun `in the sole DEX file a public static that nothing writes is a constant`() {
        for (clinit in listOf(false, true)) {
            assertEquals(c("DES"), analyzed("classes.dex" to DexBuilder.dex(cfg("public static", clinit), user)), "clinit=$clinit")
        }
    }

    @Test
    fun `a write through a subclass reaches the field of the superclass`() {
        for (clinit in listOf(false, true)) {
            val dex = DexBuilder.dex(cfg("public static", clinit), sub, user, writer("Lcom/bank/Sub;->ALG:Ljava/lang/String;"))
            assertEquals(ArgValue.Runtime, indexed(dex), "clinit=$clinit")
        }
    }

    @Test
    fun `a write whose superclass chain leaves the file stops trust in fields of the same name and type`() {
        val outside = DexBuilder.cls("Lcom/bank/Sub;", superName = "Lcom/other/Base;")
        for (flags in listOf("public static", "public static final")) {
            val dex = DexBuilder.dex(cfg(flags, false), outside, user, writer("Lcom/bank/Sub;->ALG:Ljava/lang/String;"))
            assertEquals(ArgValue.Runtime, indexed(dex), flags)
        }
        val otherName = DexBuilder.dex(cfg("public static", false), user, writer("Lcom/other/Base;->OTHER:Ljava/lang/String;"))
        assertEquals(c("DES"), indexed(otherName))
    }

    /** `Cfg.<clinit>` with these stores of (class, value) into `ALG`; `Sub` inherits the field. */
    private fun ownStores(initial: String, vararg stores: Pair<String, String>) = DexBuilder.dex(
        """
        .class public Lcom/bank/Cfg;
        .super Ljava/lang/Object;
        .field public static ALG:Ljava/lang/String;$initial
        .method static constructor <clinit>()V
        .registers 2
        ${stores.joinToString("\n") { (type, value) -> "const-string v0, \"$value\"\nsput-object v0, $type->ALG:Ljava/lang/String;" }}
        return-void
        .end method
        """,
        sub, user,
    )

    @Test
    fun `clinit writing its own field through a subclass replaces the static value`() {
        assertEquals(ArgValue.Runtime, indexed(ownStores(" = \"DES\"", "Lcom/bank/Sub;" to "AES")))
    }

    @Test
    fun `clinit writing its own field directly and through a subclass has no single value`() {
        assertEquals(ArgValue.Runtime, indexed(ownStores("", "Lcom/bank/Cfg;" to "DES", "Lcom/bank/Sub;" to "AES")))
    }

    @Test
    fun `a superclass cycle ends`() {
        val a = DexBuilder.cls("Lcom/bank/A;", superName = "Lcom/bank/B;")
        val b = DexBuilder.cls("Lcom/bank/B;", superName = "Lcom/bank/A;")
        val dex = DexBuilder.dex(cfg("public static", false), a, b, user, writer("Lcom/bank/A;->ALG:Ljava/lang/String;"))
        assertEquals(ArgValue.Runtime, indexed(dex))
    }

    @Test
    fun `a DEX file with two sections is not the sole file`() {
        val one = DexBuilder.dex(cfg("public static", false), user)
        assertEquals(c("DES"), indexed(one))
        val two = twoSections(one)
        assertEquals(2, DexIndexer.sectionOffsets(two).size)
        val sites = DexIndexer.build(two, "classes.dex", soleDex = true).callSites.filter { it.methodName == "getInstance" }
        assertEquals(listOf<ArgValue>(ArgValue.Runtime, ArgValue.Runtime), sites.map { it.resolvedArgs[0] })
    }

    /**
     * [dex] as a 041 container with two sections that share all tables. The first two string ids move to the end of the
     * data to make room for the two container header fields.
     */
    private fun twoSections(dex: ByteArray): ByteArray {
        val ids = DexBuilder.u32(dex, 0x3c).toInt()
        val strings = DexBuilder.u32(dex, 0x38).toInt()
        val moved = (dex.size + 3) / 4 * 4
        val second = moved + strings * 4
        val b = dex.copyOf(second + 0x78)
        dex.copyInto(b, moved, ids, ids + strings * 4)
        "041".forEachIndexed { i, ch -> b[4 + i] = ch.code.toByte() }
        DexBuilder.putU32(b, 0x3c, moved.toLong())
        DexBuilder.putU32(b, 0x20, second.toLong()) // file_size of the first section
        DexBuilder.putU32(b, 0x24, 0x78)
        DexBuilder.putU32(b, 0x70, b.size.toLong())
        DexBuilder.putU32(b, 0x74, 0)
        b.copyInto(b, second, 0, 0x78)
        DexBuilder.putU32(b, second + 0x20, 0x78)
        DexBuilder.putU32(b, second + 0x74, second.toLong())
        DexBuilder.fixChecksum(b)
        return b
    }
}
