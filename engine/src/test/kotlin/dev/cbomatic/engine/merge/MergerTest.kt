package dev.cbomatic.engine.merge

import dev.cbomatic.api.AssetType
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.KeyKind
import dev.cbomatic.api.Location
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.ModelOrder
import dev.cbomatic.api.PinProps
import dev.cbomatic.api.ProtocolProps
import dev.cbomatic.api.RelationKind
import dev.cbomatic.api.SigningNotes
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.policy.Fx
import dev.cbomatic.engine.policy.Fx.call
import dev.cbomatic.engine.policy.Fx.lib
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** P16a merger: one asset per identity, owners per occurrence, relations, components, capabilities, subject-only. */
class MergerTest {
    private fun kind(r: MergeResult, ref: String) = r.components.single { it.component.ref == ref }.component.kind

    @Test
    fun `same algorithm in app and in a library - one asset, two occurrences, owners kept per occurrence`() {
        val r = Fx.merge(listOf(call("com.example.app.Vault", "AES/GCM/NoPadding"), call("okhttp3.internal.X", "AES/GCM/NoPadding"), lib("okhttp", "okhttp3", "4.12.0")))
        val a = r.assets.single()
        assertEquals(2, a.occurrences.size)
        assertEquals(setOf(ComponentKind.APP, ComponentKind.LIBRARY), a.occurrences.map { kind(r, it.componentRef) }.toSet())
        assertEquals(listOf("comp:app", "comp:library"), r.components.map { it.component.ref.substringBeforeLast(':').substringBeforeLast(':') })
    }

    @Test
    fun `the same sized cipher in two DEX files - one asset, one bomRef, two occurrences`() {
        // Same class, method and offset in both files: only the DEX file differs (C02; zoo case kt053 shows this no longer).
        val one = call("com.example.app.Vault", "AES/GCM/NoPadding", params = mapOf("keySize" to "128"))
        val r = Fx.merge(listOf("classes.dex", "classes2.dex").map { one.copy(loc = one.loc.copy(file = it)) })
        val a = r.assets.single()
        assertEquals("alg:aes-128-gcm:915ff7ffd8bfc486", a.bomRef)
        assertEquals(listOf("classes.dex", "classes2.dex"), a.occurrences.map { it.loc.file })
    }

    @Test
    fun `output order - assets by bomRef, occurrences by file symbol offset, components by ref`() {
        val r = Fx.merge(
            listOf(
                call("com.example.app.Z", "DES/CBC/PKCS5Padding", offset = 9),
                call("com.example.app.A", "AES/GCM/NoPadding", offset = 7),
                call("com.example.app.A", "AES/GCM/NoPadding", offset = 3),
                call("okhttp3.B", "SHA-256", api = "MessageDigest.getInstance"),
                lib("okhttp", "okhttp3"),
            ),
        )
        assertEquals(r.assets.map { it.bomRef }.sorted(), r.assets.map { it.bomRef })
        r.assets.forEach { a -> assertEquals(a.occurrences.sortedWith(ModelOrder.occurrence), a.occurrences) }
        assertEquals(listOf(3L, 7L), r.assets.single { it.bomRef.startsWith("alg:aes-gcm") }.occurrences.map { it.loc.offset })
        assertEquals(r.components.map { it.component.ref }.sorted(), r.components.map { it.component.ref })
    }

    @Test
    fun `a signing certificate always gets its public-key and signature-algorithm assets`() {
        val der = Fx.certificate(Fx.rsaKeySpki(2048), cn = "Release")
        val r = Fx.merge(listOf(Fx.cert(der, CertRole.APK_SIGNER, file = "META-INF/CERT.RSA", analyzer = "signing", hint = "signing")))
        val cert = r.assets.single { it.type == AssetType.CERTIFICATE }
        val key = r.assets.single { it.type == AssetType.KEY }
        val sig = r.assets.single { it.bomRef == cert.relations.getValue(RelationKind.SIGNATURE_ALG).single() }
        assertEquals(listOf(key.bomRef), cert.relations[RelationKind.PUBLIC_KEY])
        assertEquals(KeyKind.SIGNING_KEY, (key.props as KeyProps).keyKind)
        assertTrue(sig.bomRef.startsWith("alg:rsa-pkcs1-1-5-sha-256"), sig.bomRef)
        val keyAlg = r.assets.single { it.bomRef == key.relations.getValue(RelationKind.ALGORITHM).single() }
        assertTrue(keyAlg.bomRef.startsWith("alg:rsa-2048:"), keyAlg.bomRef)
        assertTrue(cert.bomRef.startsWith("cert:release:"), cert.bomRef)
    }

    @Test
    fun `capability-only assets become component capabilities unless --include-capabilities`() {
        val cap = call("com.example.app.Off", "ChaCha20-Poly1305", usage = Usage.CAPABILITY)
        val r = Fx.merge(listOf(cap))
        assertTrue(r.assets.isEmpty())
        assertEquals(listOf("ChaCha20-Poly1305"), r.components.single { it.component.kind == ComponentKind.APP }.component.capabilities)
        assertEquals(1, Fx.merge(listOf(cap), includeCapabilities = true).assets.size)
    }

    @Test
    fun `--include-capabilities - provides names of a library become assets, an observed one keeps its properties`() {
        val used = call("com.example.app.Kem", "ML-KEM-768", api = "KeyPairGenerator.getInstance")
        val library = lib("bouncycastle", "org.bouncycastle").copy(provides = listOf("ML-KEM-768", "ChaCha20-Poly1305", "no such algorithm"))
        val alone = Fx.merge(listOf(used)).assets.single()
        for (findings in listOf(listOf(used, library), listOf(library, used))) {
            assertEquals(listOf(alone), Fx.merge(findings).assets, "option off: only the call")
            val r = Fx.merge(findings, includeCapabilities = true)
            assertEquals(listOf("alg:chacha20-poly1305", "alg:ml-kem-768"), r.assets.map { it.bomRef.substringBeforeLast(':') })
            assertEquals(listOf(Usage.CAPABILITY), r.assets.first().occurrences.map { it.usage })
            val observed = r.assets.last()
            assertEquals(alone.props, observed.props)
            assertEquals(mapOf(ComponentKind.APP to Usage.CALLED, ComponentKind.LIBRARY to Usage.CAPABILITY), observed.occurrences.associate { kind(r, it.componentRef) to it.usage })
        }
    }

    @Test
    fun `--subject-only drops assets used only outside the subject packages, APP and LIBRARY components stay`() {
        val findings = listOf(
            call("com.example.sdk.Crypto", "AES/GCM/NoPadding"),
            call("com.example.app.Main", "DES/CBC/PKCS5Padding"),
            call("okhttp3.X", "SHA-256", api = "MessageDigest.getInstance"),
            lib("okhttp", "okhttp3"),
        )
        val r = Fx.merge(findings, Fx.options(listOf("com.example.sdk"), subjectOnly = true))
        assertEquals(listOf("alg:aes-gcm"), r.assets.map { it.bomRef.substringBeforeLast(':') })
        assertEquals(setOf(ComponentKind.APP, ComponentKind.LIBRARY, ComponentKind.SDK_UNDER_ANALYSIS), r.components.map { it.component.kind }.toSet())
        assertEquals(3, Fx.merge(findings, Fx.options(listOf("com.example.sdk"))).assets.size, "without --subject-only nothing is dropped")
    }

    @Test
    fun `a code finding goes on the protocol asset of its stack, created if absent`() {
        val alone = Fx.merge(listOf(Fx.trustAll("com.example.app.Tm"))).assets.single()
        assertEquals(listOf("TRUST_ALL"), (alone.props as ProtocolProps).codeFindings)
        assertTrue(alone.bomRef.startsWith("proto:tls-platform:"))
        val merged = Fx.merge(listOf(Fx.tls(cleartext = true), Fx.trustAll("com.example.app.Tm"))).assets.single()
        assertEquals(2, merged.occurrences.size)
        assertEquals(true, (merged.props as ProtocolProps).cleartextPermitted)
        assertEquals(alone.bomRef, merged.bomRef)
    }

    @Test
    fun `native libraries are keyed by library name and file name`() {
        fun ssl(path: String, version: String) = lib("openssl", path, version, ecosystem = "native", file = path)
        val r = Fx.merge(
            listOf(ssl("lib/arm64-v8a/libssl.so", "1.1.1w"), ssl("lib/x86_64/libssl.so", "1.1.1w"), ssl("lib/arm64-v8a/libfoo.so", "3.0.2")),
        )
        val libs = r.components.filter { it.library == "openssl" }.map { it.component.name to it.component.version }.sortedBy { it.first }
        assertEquals(listOf("openssl (libfoo.so)" to "3.0.2", "openssl (libssl.so)" to "1.1.1w"), libs)
    }

    @Test
    fun `Cronet 133 or later gets the X25519MLKEM768 capability note, never a hybrid asset`() {
        fun cronet(v: String) = lib("cronet", "lib/arm64-v8a/libcronet.$v.so", v, ecosystem = "native", file = "lib/arm64-v8a/libcronet.$v.so")
        val new = Fx.merge(listOf(cronet("155.0.8059.16"))).components.single { it.library == "cronet" }.component
        assertTrue(new.capabilities.any { it.startsWith("X25519MLKEM768 on by default") }, new.capabilities.toString())
        val old = Fx.merge(listOf(cronet("120.0.6099.0"))).components.single { it.library == "cronet" }.component
        assertTrue(old.capabilities.none { it.startsWith("X25519MLKEM768") })
        assertTrue(Fx.merge(listOf(cronet("155.0.8059.16"))).assets.isEmpty())
    }

    @Test
    fun `occurrences beyond the cap are counted, not kept`() {
        val r = Fx.merge((1L..3L).map { call("com.example.app.A", "AES/GCM/NoPadding", offset = it) }, maxOccurrences = 2)
        val a = r.assets.single()
        assertEquals(listOf(1L, 2L), a.occurrences.map { it.loc.offset })
        assertEquals(1, a.occurrencesOmitted)
    }

    @Test
    fun `a pin with a pin-db match gives the CA certificate, its key and the pin linked to it`() {
        val r = Fx.merge(listOf(Fx.pin("r/mIkG3eEpVdm+u/ko/cwxzOMo1bk4TyHIlByibiA5E=", Fx.caKey())))
        val cert = r.assets.single { it.type == AssetType.CERTIFICATE }
        val pin = r.assets.single { it.type == AssetType.PIN }
        val props = pin.props as PinProps
        assertEquals(cert.bomRef, props.matchedCertRef)
        assertEquals("pinned: Example Root CA", props.pinDbText)
        val key = r.assets.single { it.type == AssetType.KEY }
        assertEquals(listOf(key.bomRef), cert.relations[RelationKind.PUBLIC_KEY])
        assertNotNull(key.relations[RelationKind.ALGORITHM])
        val unmatched = Fx.merge(listOf(Fx.pin("AAAAG3eEpVdm+u/ko/cwxzOMo1bk4TyHIlByibiA5E=", null))).assets.single()
        assertNull((unmatched.props as PinProps).matchedCertRef)
    }

    @Test
    fun `input facts come from InputFact codes and the manifest`() {
        val r = Fx.merge(listOf(InputFact(Location("app.apk", null, 0), null, Usage.CONFIG, Confidence.HIGH, "ingest", "JANUS", "file starts with the DEX magic")))
        assertTrue(r.input.janus)
        assertTrue(r.assets.isEmpty())
        assertEquals(24, r.input.minSdk)
        assertEquals(false, r.input.debuggable)
        assertTrue(r.input.unknownSigningBlocks.isEmpty())
    }

    @Test
    fun `unknown signing blocks are listed once each, sorted, and are no assets`() {
        fun block(file: String, detail: String) =
            InputFact(Location(file, null, 0), null, Usage.CONFIG, Confidence.HIGH, "signing", SigningNotes.UNKNOWN_BLOCK, detail)
        val r = Fx.merge(listOf(block("b", "x"), block("a", "z"), block("a", "y"), block("b", "x")))
        assertEquals(listOf("a" to "y", "a" to "z", "b" to "x"), r.input.unknownSigningBlocks.map { it.location to it.detail })
        assertTrue(r.assets.isEmpty())
    }
}
