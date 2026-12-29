package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.dex.Track.CIPHER
import dev.cbomatic.analyzers.dex.Track.GET_CIPHER
import dev.cbomatic.analyzers.dex.Track.arg
import dev.cbomatic.analyzers.dex.Track.c
import dev.cbomatic.api.ArgValue
import dev.cbomatic.fixtures.android.DexBuilder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** A02c: `invoke-custom` string joins of `StringConcatFactory`, and hostile forms of them. */
class ConcatCallSiteTest {
    private val s = "Ljava/lang/String;"
    private val factory = "Ljava/lang/invoke/StringConcatFactory;"
    private val head = "Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;"

    /** `invoke-custom` of [name] on [owner]; [extra] are the static arguments as smali writes them. */
    private fun custom(
        regs: String,
        params: String,
        vararg extra: String,
        name: String = "makeConcatWithConstants",
        owner: String = factory,
        returns: String = s,
        more: String = if (name == "makeConcat") "" else "$s[Ljava/lang/Object;",
    ): String {
        val op = if (".." in regs) "invoke-custom/range" else "invoke-custom"
        return "$op {$regs}, call_site_0(\"$name\", ($params)$returns${extra.joinToString("") { ", $it" }})" +
            "@$owner->$name($head$more)Ljava/lang/invoke/CallSite;"
    }

    private fun body(load: String, call: String) = "$load\n$call\nmove-result-object v0\n$GET_CIPHER\nreturn-void"

    private fun joined(load: String, call: String, registers: Int = 8): ArgValue =
        arg(Track.sites(body(load, call), registers), CIPHER, "getInstance", 0)

    private val mode = "const-string v1, \"CBC\""

    @Test
    fun `recipe with arguments and constants`() {
        assertEquals(c("AES/CBC"), joined(mode, custom("v1", s, "\"AES/\\u0001\"")))
        assertEquals(c("AES/CBC/x"), joined(mode, custom("v1", s, "\"\\u0002\\u0001\\u0002\"", "\"AES/\"", "\"/x\"")))
    }

    @Test
    fun makeConcat() {
        val load = "const-string v1, \"AES/\"\nconst-string v2, \"GCM\""
        assertEquals(c("AES/GCM"), joined(load, custom("v1, v2", "$s$s", name = "makeConcat")))
    }

    @Test
    fun `wide, char, int and boolean arguments are written as Java writes them`() {
        val load = "const-wide/16 v1, 0x200\nconst/16 v3, 0x43\nconst/4 v4, 0x5\nconst/4 v5, 0x1"
        assertEquals(c("512C5true"), joined(load, custom("v1, v2, v3, v4, v5", "JCIZ", "\"\\u0001\\u0001\\u0001\\u0001\"")))
    }

    @Test
    fun `an unknown part gives the runtime value`() {
        assertEquals(ArgValue.Runtime, joined("", custom("v1", s, "\"AES/\\u0001\"")))
        // A `char[]` joins as `[C@..`, not as its characters.
        val chars = "const/4 v2, 0x1\nnew-array v1, v2, [C"
        assertEquals(ArgValue.Runtime, joined(chars, custom("v1", "[C", "\"AES/\\u0001\"")))
    }

    @Test
    fun `a device identifier stays marked`() {
        val load = "sget-object v1, Landroid/os/Build;->MODEL:$s"
        val site = Track.sites(body(load, custom("v1", s, "\"AES/\\u0001\""))).first { it.methodName == "getInstance" }
        assertEquals(listOf<String?>(ConstantTracker.DEVICE_ID), site.argSources)
    }

    @Test
    fun `another bootstrap method gives the runtime value`() {
        assertEquals(ArgValue.Runtime, joined(mode, custom("v1", s, "\"AES/\\u0001\"", owner = "Lcom/bank/Factory;")))
        assertEquals(ArgValue.Runtime, joined(mode, custom("v1", s, "\"AES/\\u0001\"", name = "other")))
    }

    @Test
    fun `a bootstrap with other parameters gives the runtime value`() {
        assertEquals(ArgValue.Runtime, joined(mode, custom("v1", s, "\"AES/\\u0001\"", more = s)))
        assertEquals(ArgValue.Runtime, joined(mode, custom("v1", s, "\"AES/\\u0001\"", more = "$s$s")))
        assertEquals(ArgValue.Runtime, joined(mode, custom("v1", s, name = "makeConcat", more = s)))
    }

    @Test
    fun `more than 200 argument slots give the runtime value`() {
        fun longs(n: Int) = joined(
            (0 until n).joinToString("\n") { "const-wide/16 v${1 + 2 * it}, 0x1" },
            custom("v1 .. v${2 * n}", "J".repeat(n), name = "makeConcat"),
            registers = 210,
        )
        assertEquals(c("1".repeat(100)), longs(100))
        assertEquals(ArgValue.Runtime, longs(101))
    }

    @Test
    fun `a call site that the factory would refuse gives the runtime value`() {
        val bad = listOf(
            custom("v1", s), // no recipe
            custom("v1", s, "0x7"), // recipe is not a string
            custom("v1", s, "\"\\u0001\\u0001\""), // more argument marks than arguments
            custom("v1", s, "\"AES\""), // fewer
            custom("v1", s, "\"\\u0002\\u0001\""), // no constant for the mark
            custom("v1", s, "\"\\u0001\"", "\"left over\""),
            custom("v1", s, "\"\\u0002\\u0001\"", "0x7"), // a constant that is not a string
            custom("v1", "$s$s", "\"\\u0001\\u0001\""), // one register for two arguments
            custom("v1, v2", s, "\"\\u0001\""), // two registers for one argument
            custom("v1", s, "\"\\u0001\"", returns = "Ljava/lang/Object;"),
            custom("v1", s, "\"x\"", name = "makeConcat"), // makeConcat takes no recipe
        )
        for (call in bad) assertEquals(ArgValue.Runtime, joined(mode, call), call)
    }

    @Test
    fun `recipe length, result length and argument count are bounded`() {
        val long = "x".repeat(4097)
        assertEquals(ArgValue.Runtime, joined(mode, custom("v1", s, "\"$long\\u0001\"")))
        val half = "const-string v1, \"${"y".repeat(2049)}\""
        assertEquals(ArgValue.Runtime, joined(half, custom("v1, v1", "$s$s", name = "makeConcat")))
        fun many(n: Int) = joined(
            (1..n).joinToString("\n") { "const-string v$it, \"a\"" },
            custom("v1 .. v$n", s.repeat(n), name = "makeConcat"),
            registers = 210,
        )
        assertEquals(c("a".repeat(200)), many(200))
        assertEquals(ArgValue.Runtime, many(201))
    }

    @Test
    fun `a damaged call site gives the runtime value and the DEX is still read`() {
        // The second method has the shape the trust-manager check reads; the first one is also read for key sizes.
        val trust = """
            .class public Lcom/bank/U;
            .super Ljava/lang/Object;
            .method public checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V
                .registers 4
                ${custom("p2", s, "\"AES/\\u0001\"")}
                return-void
            .end method
        """
        val call = custom("v1", s, "\"AES/\\u0001\"")
        val bytes = DexBuilder.dex(DexBuilder.cls("Lcom/bank/T;", body = body(mode, call), registers = 8), trust)
        val le = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val map = le.getInt(0x34)
        val entry = (0 until le.getInt(map)).map { map + 4 + it * 12 }.first { le.getShort(it).toInt() == 0x0007 } // call_site_id_item
        val ids = List(le.getInt(entry + 4)) { le.getInt(entry + 8) + it * 4 }
        // Past the end, not an array, and an array whose values are cut.
        val damages: List<(ByteBuffer, Int) -> Unit> = listOf(
            { b, id -> b.putInt(id, 0x7fffff00) },
            { b, id -> b.putInt(id, 0) },
            { b, id -> b.put(b.getInt(id) + 1, 0x3f) },
        )
        val copies = damages.map { damage ->
            bytes.copyOf().also { copy -> ids.forEach { damage(ByteBuffer.wrap(copy).order(ByteOrder.LITTLE_ENDIAN), it) } }
        }
        // And an `invoke-custom` (0xfc, one register, call site index) that names a call site the file does not have.
        val noSuchSite = bytes.copyOf()
        val calls = (0x70 until noSuchSite.size - 6 step 2).filter { noSuchSite[it] == 0xfc.toByte() && noSuchSite[it + 1] == 0x10.toByte() }
        calls.forEach { noSuchSite[it + 3] = 0x7f }
        assertTrue(calls.isNotEmpty())
        for (copy in copies + listOf(noSuchSite)) {
            assertEquals(ArgValue.Runtime, arg(DexIndexer.build(copy, "classes.dex").callSites, CIPHER, "getInstance", 0))
        }
    }
}
