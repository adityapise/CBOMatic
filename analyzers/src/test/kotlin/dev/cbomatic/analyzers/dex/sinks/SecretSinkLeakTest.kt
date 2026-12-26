package dev.cbomatic.analyzers.dex.sinks

import dev.cbomatic.analyzers.dex.sinks.Ir.Companion.S
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.SecretKeyFound
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json

/** §5.5: SECRET arguments appear only as ArgValue.Secret; no form of the canary survives serialisation. */
class SecretSinkLeakTest {
    private val text = "Can4ry-Pa55w0rd!"
    private val bytes = byteArrayOf(0x5a, 0x13, 0x7f, 0x02, 0x9c.toByte(), 0x44, 0x61, 0x0e, 0xd3.toByte(), 0x28, 0x77, 0xb1.toByte(), 0x05, 0xee.toByte(), 0x3a, 0x90.toByte())
    private val hex = bytes.joinToString("") { "%02x".format(it) }

    private fun allSecretSinks(): List<RawFinding> {
        val ir = Ir()
        val c = { v: String -> ArgValue.Const(v) }
        ir.new(SinkTable.SECRET_KEY_SPEC, "([B$S)V", c(hex), c("AES"))
        ir.new(SinkTable.SECRET_KEY_SPEC, "([BII$S)V", ArgValue.Possible(listOf(ArgValue.Const(hex), ArgValue.Const(hex + "00"))), c("0"), c("16"), c("AES"))
        ir.new(SinkTable.PBE_SPEC, "([C[BII)V", c(text), c("00"), c("10"), c("128"))
        val spec = ir.new(SinkTable.PBE_SPEC, "([C)V", c(text))
        val f = ir.static(SinkTable.SKF, "getInstance", "($S)${SinkTable.SKF}", c("PBKDF2WithHmacSHA256"))
        ir.call(f, SinkTable.SKF, "generateSecret", "(Ljava/security/spec/KeySpec;)Ljavax/crypto/SecretKey;", ArgValue.Runtime, origins = listOf(spec))
        ir.new(SinkTable.SECURE_RANDOM, "([B)V", c(hex))
        val r = ir.static(SinkTable.SECURE_RANDOM, "getInstance", "($S)${SinkTable.SECURE_RANDOM}", c("SHA1PRNG"))
        ir.call(r, SinkTable.SECURE_RANDOM, "setSeed", "([B)V", c(hex))
        ir.call(null, SinkTable.SECURE_RANDOM, "setSeed", "([B)V", c(hex))
        val ks = ir.static(SinkTable.KEYSTORE, "getInstance", "($S)${SinkTable.KEYSTORE}", c("PKCS12"))
        ir.call(ks, SinkTable.KEYSTORE, "load", "(Ljava/io/InputStream;[C)V", ArgValue.Runtime, c(text))
        ir.call(null, SinkTable.KEYSTORE, "load", "(Ljava/io/InputStream;[C)V", ArgValue.Runtime, c(text))
        ir.new(SinkTable.PKCS8_SPEC, "([B)V", c(hex))
        val md = ir.static(SinkTable.DIGEST, "getInstance", "($S)${SinkTable.DIGEST}", c("SHA-256"))
        val d = ir.call(md, SinkTable.DIGEST, "digest", "([B)[B", c(hex))
        ir.new(SinkTable.SECRET_KEY_SPEC, "([B$S)V", ArgValue.Runtime, c("AES"), origins = listOf(d, null))
        return ir.run()
    }

    @Test
    fun `no form of a secret canary appears in any serialised finding`() {
        val findings = allSecretSinks()
        assertEquals(12, findings.size)
        val json = Json.encodeToString(ListSerializer(RawFinding.serializer()), findings)
        val forms = listOf(
            text, hex, hex.uppercase(), String(bytes, Charsets.ISO_8859_1),
            Base64.getEncoder().encodeToString(bytes), Base64.getEncoder().encodeToString(text.toByteArray()),
            text.toByteArray().joinToString("") { "%02x".format(it) },
        )
        forms.forEach { assertFalse(json.contains(it), "leaked: $it") }
        assertTrue(json.contains("\"kind\":\"secret\""), "secrets are present as shapes")
        val high = findings.filterIsInstance<SecretKeyFound>().first()
        assertTrue(high.sha256IfHighEntropy != null, "a HIGH-entropy key gets only its SHA-256 (§5.5)")
    }

    @Test
    fun `every secret-bearing param is an ArgValue Secret`() {
        val keys = setOf("password", "seed", "input")
        val params = allSecretSinks().filterIsInstance<dev.cbomatic.api.AlgorithmUse>().flatMap { it.params.entries }
        val secret = params.filter { it.key in keys }
        assertTrue(secret.size >= 6)
        secret.forEach { assertTrue(it.value is ArgValue.Secret, "${it.key} = ${it.value}") }
        params.filter { it.key == "material" }.forEach { assertTrue(it.value is ArgValue.Secret, "PKCS#8 material is SECRET") }
    }
}
