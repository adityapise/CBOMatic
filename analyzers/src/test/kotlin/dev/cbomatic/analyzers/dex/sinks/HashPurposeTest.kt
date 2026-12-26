package dev.cbomatic.analyzers.dex.sinks

import dev.cbomatic.analyzers.dex.sinks.Ir.Companion.S
import dev.cbomatic.analyzers.dex.sinks.SinkTable.CIPHER
import dev.cbomatic.analyzers.dex.sinks.SinkTable.DIGEST
import dev.cbomatic.analyzers.dex.sinks.SinkTable.MAC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.SECRET_KEY_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.SIGNATURE
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.Purpose
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** §5.1.6: digest purpose from intra-procedural flow (the cache-key allowlist is applied by the attributor). */
class HashPurposeTest {
    private fun Ir.digest(): AlgorithmUse = run().filterIsInstance<AlgorithmUse>().first { it.sinkApi == "MessageDigest.getInstance" }

    /** `md = MessageDigest.getInstance("SHA-256"); d = md.digest(x)`; returns the index of `d`. */
    private fun Ir.hashed(): Int {
        val md = static(DIGEST, "getInstance", "($S)$DIGEST", c("SHA-256"))
        return call(md, DIGEST, "digest", "([B)[B", rt)
    }

    @Test
    fun `digest output into Signature is signature`() {
        val ir = Ir()
        val d = ir.hashed()
        val sig = ir.static(SIGNATURE, "getInstance", "($S)$SIGNATURE", ir.c("NONEwithECDSA"))
        ir.call(sig, SIGNATURE, "update", "([B)V", ir.rt, origins = listOf(d))
        assertEquals(Purpose.SIGNATURE, ir.digest().purpose)
    }

    @Test
    fun `digest output into Mac is integrity`() {
        val ir = Ir()
        val d = ir.hashed()
        val mac = ir.static(MAC, "getInstance", "($S)$MAC", ir.c("HmacSHA256"))
        ir.call(mac, MAC, "doFinal", "([B)[B", ir.rt, origins = listOf(d))
        assertEquals(Purpose.INTEGRITY, ir.digest().purpose)
    }

    @Test
    fun `key-derivation wins when the same digest also reaches a Mac`() {
        val ir = Ir()
        val d = ir.hashed()
        ir.new(SECRET_KEY_SPEC, "([B$S)V", ir.rt, ir.c("HmacSHA256"), origins = listOf(d, null))
        val mac = ir.static(MAC, "getInstance", "($S)$MAC", ir.c("HmacSHA256"))
        ir.call(mac, MAC, "update", "([B)V", ir.rt, origins = listOf(d))
        assertEquals(Purpose.KEY_DERIVATION, ir.digest().purpose)
    }

    @Test
    fun `a digest with no known consumer is unknown, and the receiver link does not count`() {
        val ir = Ir()
        val d = ir.hashed()
        // The digest bytes as the receiver of a Signature call is not a data flow into it.
        ir.add(SIGNATURE, "update", "()V", d)
        assertEquals(Purpose.UNKNOWN, ir.digest().purpose)
    }

    @Test
    fun `only MessageDigest findings carry a purpose`() {
        val ir = Ir()
        ir.static(CIPHER, "getInstance", "($S)$CIPHER", ir.c("AES/GCM/NoPadding"))
        assertNull(ir.alg().purpose)
    }

    private fun Ir.add(owner: String, name: String, desc: String, receiver: Int) = call(receiver, owner, name, desc)
}
