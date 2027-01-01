package dev.cbomatic.engine.attribute

import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.Purpose
import dev.cbomatic.engine.attribute.Findings.aesGcm
import dev.cbomatic.engine.attribute.Findings.call
import dev.cbomatic.engine.attribute.Findings.lib
import dev.cbomatic.engine.attribute.Findings.run
import kotlin.test.Test
import kotlin.test.assertEquals

/** §5.1.3 provider-subtree suppression and §5.1.6 cache-key allowlist. */
class SuppressionTest {
    private val rt = ArgValue.Runtime

    @Test
    fun `shaded BC found by structure - runtime call sites in its subtree are suppressed, component Bouncy Castle with version`() {
        val r = run(
            listOf(
                lib("bouncy-castle", "zoo.shade.bc", "1.80", listOf("provider:BC")),
                call("zoo.shade.bc.jcajce.CipherSpi", rt),
                call("zoo.shade.bc.jcajce.CipherSpi", aesGcm),
                call("com.example.app.Vault", rt),
            ),
        )
        assertEquals(1, r.suppressedRuntimeCalls)
        val bc = r.libraries.single()
        assertEquals(Triple("Bouncy Castle", "1.80", true), Triple(bc.display, bc.version, bc.structural))
        val calls = r.findings.filter { it.finding is AlgorithmUse }
        assertEquals(listOf(ComponentKind.LIBRARY to aesGcm, ComponentKind.APP to rt), calls.map { it.owner.kind to (it.finding as AlgorithmUse).rawAlgorithm })
    }

    @Test
    fun `an unknown provider name found by structure is suppressed too`() {
        val r = run(listOf(lib("VendorSec", "com.vendor.sec", "2.5", listOf("provider:VendorSec")), call("com.vendor.sec.Engine", rt)))
        assertEquals(1, r.suppressedRuntimeCalls)
        assertEquals("VendorSec", r.libraries.single().display)
    }

    @Test
    fun `an unknown provider name is never the owner - app code stays APP, other code UNATTRIBUTED (TRI01-7)`() {
        val r = run(
            listOf(
                lib("AESProvider", "com.example.core.aes", null, listOf("provider:AESProvider")),
                lib("LinuxPRNG", "com.example.dbx.core", null, listOf("provider:LinuxPRNG")),
                call("com.example.core.aes.AESTransformer", ArgValue.Const("AES/ECB/NoPadding")),
                call("com.example.dbx.core.android.Connector", ArgValue.Const("SHA1withRSA"), api = "Signature.getInstance"),
                call("com.example.core.aes.Engine", rt),
            ),
        )
        assertEquals(1, r.suppressedRuntimeCalls, "the subtree is still suppressed like a provider (§5.8)")
        assertEquals(listOf(ComponentKind.APP to "com.example.app", ComponentKind.UNATTRIBUTED to ""), r.findings.filter { it.finding is AlgorithmUse }.map { it.owner.kind to it.owner.name })
        assertEquals(listOf("AESProvider", "LinuxPRNG"), r.libraries.map { it.display }, "the components stay")
    }

    @Test
    fun `Ktor is a known library`() {
        val f = run(listOf(call("io.ktor.network.tls.TLSClientHandshake", ArgValue.Const("ECDH"), api = "KeyAgreement.getInstance"))).findings.single()
        assertEquals(ComponentKind.LIBRARY to "Ktor", f.owner.kind to f.owner.name)
    }

    @Test
    fun `known crypto-provider prefixes suppress without a structural match, other libraries do not`() {
        val r = run(listOf(call("org.conscrypt.OpenSSLCipher", rt), call("okhttp3.internal.X", rt), lib("conscrypt", "org.conscrypt"), lib("okhttp", "okhttp3")))
        assertEquals(1, r.suppressedRuntimeCalls)
        assertEquals(listOf(OwnerHint.CodePackage("okhttp3.internal.X")), r.findings.filter { it.finding is AlgorithmUse }.map { it.finding.componentHint })
    }

    @Test
    fun `okio cache call site is cache-key with its reason, flow purposes are kept`() {
        val okio = call("okio.ByteString\$Companion", ArgValue.Const("MD5"), api = "MessageDigest.getInstance", purpose = Purpose.UNKNOWN)
        val kdf = call("okio.ByteString", ArgValue.Const("SHA-256"), api = "MessageDigest.getInstance", purpose = Purpose.KEY_DERIVATION)
        val app = call("com.example.app.H", ArgValue.Const("SHA-256"), api = "MessageDigest.getInstance", purpose = Purpose.UNKNOWN)
        val out = run(listOf(okio, kdf, app)).findings.map { it.finding as AlgorithmUse }
        assertEquals(listOf(Purpose.CACHE_KEY, Purpose.KEY_DERIVATION, Purpose.UNKNOWN), out.map { it.purpose })
        assertEquals(ArgValue.Const("okio md5()/sha1() helpers used for cache keys"), out[0].params[Attributor.PURPOSE_REASON])
    }
}
