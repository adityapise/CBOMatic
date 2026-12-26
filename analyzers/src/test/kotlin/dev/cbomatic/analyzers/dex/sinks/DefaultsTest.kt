package dev.cbomatic.analyzers.dex.sinks

import dev.cbomatic.analyzers.dex.DexAnalyzer
import dev.cbomatic.analyzers.dex.sinks.Ir.Companion.S
import dev.cbomatic.analyzers.manifest.ManifestAnalyzer
import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.CipherDefault
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.KeyTemplateFound
import dev.cbomatic.fixtures.android.AppSpec
import dev.cbomatic.fixtures.android.AxmlBuilder
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** §5.1.5 defaults from M0-09 (F2, F3, F4), read from defaults.yaml. */
class DefaultsTest {
    private fun cipher(alg: String) = Ir().let { ir ->
        ir.static(SinkTable.CIPHER, "getInstance", "($S)${SinkTable.CIPHER}", ir.c(alg))
        ir.alg()
    }

    @Test
    fun `the bundled androidDefaults are the M0-09 values`() {
        val d = FakeContext.BUNDLED_THRESHOLDS.android
        assertEquals(CipherDefault("ECB", "PKCS5Padding", AlgFlag.DEFAULTED_MODE), d.cipher["AES"])
        assertEquals(CipherDefault("ECB", "NoPadding", AlgFlag.PROVIDER_DEFAULT_PADDING), d.cipher["RSA"])
        assertEquals(true, d.oaepMgf1SameAsOaep)
        assertEquals(mapOf("AES" to 128, "EC" to 256, "HMACSHA1" to 160, "HMACSHA224" to 224, "HMACSHA256" to 256, "HMACSHA384" to 384, "HMACSHA512" to 512, "RSA" to 2048), d.keystoreKeySize)
    }

    @Test
    fun `bare AES is ECB with PKCS5Padding and DEFAULTED_MODE`() {
        val f = cipher("aes")
        assertEquals(ArgValue.Const("ECB") to ArgValue.Const("PKCS5Padding"), f.params["mode"] to f.params["padding"])
        assertEquals(listOf(AlgFlag.DEFAULTED_MODE), f.flags)
    }

    @Test
    fun `bare RSA is textbook RSA (F3)`() {
        val f = cipher("RSA")
        assertEquals(ArgValue.Const("NoPadding"), f.params["padding"])
        assertEquals(listOf(AlgFlag.PROVIDER_DEFAULT_PADDING), f.flags)
        assertEquals(emptyList(), cipher("AES/GCM/NoPadding").flags, "a full transformation is not defaulted")
    }

    @Test
    fun `OAEP without a spec uses the OAEP digest for MGF1 (F2)`() {
        val f = cipher("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
        assertEquals(ArgValue.Const("SHA-256") to ArgValue.Const("true"), f.params["mgfDigest"] to f.params["mgf1Default"])
        val ir = Ir()
        val spec = ir.new(SinkTable.OAEP_SPEC, "(${S}${S}Ljava/security/spec/AlgorithmParameterSpec;Ljavax/crypto/spec/PSource;)V", ir.rt, ir.rt, ir.rt, ir.rt)
        val c = ir.static(SinkTable.CIPHER, "getInstance", "($S)${SinkTable.CIPHER}", ir.c("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"))
        ir.call(c, SinkTable.CIPHER, "init", "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V", ir.c("1"), ir.rt, ir.rt, origins = listOf(null, null, spec))
        val withSpec = ir.alg()
        assertEquals(ArgValue.Runtime, withSpec.params["mgfDigest"], "an untracked OAEPParameterSpec makes the digests runtime")
        assertNull(withSpec.params["mgf1Default"])
    }

    @Test
    fun `Keystore key sizes default per algorithm with source default (F4)`() {
        for ((alg, size) in listOf("RSA" to 2048, "EC" to 256, "AES" to 128, "HmacSHA256" to 256)) {
            val ir = Ir()
            val b = ir.new(SinkTable.KGPS_BUILDER, "(${S}I)V", ir.c("k"), ir.c("4"))
            val spec = ir.call(b, SinkTable.KGPS_BUILDER, "build", "()Landroid/security/keystore/KeyGenParameterSpec;")
            val owner = if (alg == "RSA" || alg == "EC") SinkTable.KPG else SinkTable.KEYGEN
            val g = ir.static(owner, "getInstance", "($S$S)$owner", ir.c(alg), ir.c("AndroidKeyStore"))
            ir.call(g, owner, if (owner == SinkTable.KPG) "initialize" else "init", "(Ljava/security/spec/AlgorithmParameterSpec;)V", ir.rt, origins = listOf(spec))
            val t = ir.run().filterIsInstance<KeyTemplateFound>().single()
            assertEquals(size to "default", t.props.size to t.props.sizeSource, alg)
        }
        val unknown = Ir()
        unknown.new(SinkTable.KGPS_BUILDER, "(${S}I)V", unknown.c("k"), unknown.c("4"))
        val t = unknown.run().filterIsInstance<KeyTemplateFound>().single()
        assertEquals(Triple("runtime", null, "unknown"), Triple(t.algorithm, t.props.size, t.props.sizeSource))
    }

    @Test
    fun `debuggable input gives the unshrunk-build coverage note from the manifest and from BuildConfig`() {
        val view = MapArtifactView.apk(AxmlBuilder.apk(AppSpec(debuggable = true)).zip.build())
        val m = ManifestAnalyzer()
        val r = m.analyze(m.units(view, FakeContext()).single(), view, FakeContext())
        assertEquals(listOf(DexAnalyzer.UNSHRUNK), r.coverageSignals.map { it.code })
        assertNull(r.coverageSignals.single().affects)
        val dex = DexBuilder.dex(
            """
            .class public final Lcom/bank/BuildConfig;
            .super Ljava/lang/Object;
            .field public static final DEBUG:Z = true
            """,
        )
        val dv = MapArtifactView(InputKind.APK, mapOf("" to mapOf("classes.dex" to dex)))
        val d = DexAnalyzer()
        val dr = d.analyze(d.units(dv, FakeContext()).single(), dv, FakeContext())
        assertEquals(listOf(DexAnalyzer.UNSHRUNK), dr.coverageSignals.map { it.code })
    }
}
