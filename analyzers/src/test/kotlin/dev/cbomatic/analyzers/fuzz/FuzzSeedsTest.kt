package dev.cbomatic.analyzers.fuzz

import dev.cbomatic.analyzers.hermes.HbcImage
import dev.cbomatic.analyzers.material.HermesFiles
import dev.cbomatic.analyzers.tls.TlsTestSupport
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.ElfBuilder
import dev.cbomatic.fixtures.FuzzSeeds
import dev.cbomatic.fixtures.SigningBlockBuilder
import dev.cbomatic.fixtures.ZipBuilder
import dev.cbomatic.fixtures.android.AabProtoBuilder
import dev.cbomatic.fixtures.android.AxmlBuilder
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * The seed corpus of the analyzer fuzz targets: where each seed comes from, and that all of them are committed. Key pairs
 * are throwaway test keys; signatures differ from run to run, so committed files are not compared byte by byte.
 */
class FuzzSeedsTest {
    @Test
    fun `AXML and ARSC seeds are committed`() = check(AxmlFuzzTest::class.java, "load", mapOf(
        "manifest" to FuzzApp.apk.manifest,
        "table" to FuzzApp.apk.arsc,
        "nsc" to AxmlBuilder.nscXml(false),
        "pool-claim" to AxmlBuilder.claimPoolStrings(FuzzApp.apk.manifest, 0x7fffffffu),
        "str-len" to AxmlBuilder.claimStringLength(FuzzApp.apk.manifest),
        "attr-claim" to AxmlBuilder.claimAttributeSize(FuzzApp.apk.manifest),
        "no-names" to AxmlBuilder.badEntryNames(FuzzApp.apk.arsc),
        "str-start" to AxmlBuilder.wrapStringStart(FuzzApp.apk.manifest),
        "bag-claim" to AxmlBuilder.claimBagValues(FuzzApp.apk.arsc),
        "bag-cut" to AxmlBuilder.cutBag(FuzzApp.apk.arsc),
        "cfg-size" to AxmlBuilder.claimConfigSize(FuzzApp.apk.arsc),
        "pkg-claim" to FuzzApp.apk.arsc.copyOf().also { it[11] = 0x7f },
    ))

    @Test
    fun `protobuf seeds are committed`() = check(PbFuzzTest::class.java, "load", mapOf(
        "manifest" to AabProtoBuilder.manifest(FuzzApp.spec, FuzzApp.apk.ids).toByteArray(),
        "table" to AabProtoBuilder.table(FuzzApp.spec, FuzzApp.apk.ids).toByteArray(),
        "nsc" to AabProtoBuilder.nscXml(true).toByteArray(),
    ))

    @Test
    fun `NSC seeds are committed`() {
        val t = TlsTestSupport
        val nested = t.nsc(t.el("domain-config", t.domain("a.example"), t.el("domain-config", t.domain("b.a.example"), t.pinSet("2027-02-30", t.pin("x"), t.pin(t.PIN_A, "SHA-1")))))
        check(NscFuzzTest::class.java, "parse", mapOf("rich" to t.richNsc(), "nested" to nested, "raw-anchor" to t.nsc(t.el("base-config", t.anchors(t.rawCerts(t.RAW_ID), t.certs("other")))))
            .mapValues { FuzzApp.node(it.value).toByteArray() })
    }

    @Test
    fun `ASN1 seeds are committed`() {
        val ec = CertBuilder.ec()
        val rsa = CertBuilder.rsa(1024)
        val cert = CertBuilder.selfSigned(ec)
        val legacyKey = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END RSA PRIVATE KEY-----\n"
        check(Asn1FuzzTest::class.java, "sniff", mapOf(
            "cert-ec" to cert,
            "cert-dsa" to CertBuilder.selfSigned(CertBuilder.dsa(1024)),
            "cert-ext" to CertBuilder.withExtensions(rsa, 3),
            "bad-utf8" to CertBuilder.badUtf8Name(ec),
            "bad-time" to CertBuilder.badTime(ec),
            "long-oid" to CertBuilder.longSignatureOid(ec),
            "empty-tbs" to byteArrayOf(0x30, 6, 0x30, 0, 0x30, 0, 3, 0),
            "cert-pem" to CertBuilder.pem("CERTIFICATE", cert).toByteArray(),
            "cert-base64" to Base64.getEncoder().encode(cert),
            "spki-ec" to ec.public.encoded,
            "spki-rsa" to rsa.public.encoded,
            "spki-explicit" to CertBuilder.explicitEcSpki().encoded,
            "pkcs8-ec" to ec.private.encoded,
            "pkcs8-rsa" to rsa.private.encoded,
            "pem-legacy" to legacyKey.toByteArray(),
            "jks" to byteArrayOf(-2, -19, -2, -19, 0, 0, 0, 2, 0, 0, 0, 0),
            "bks" to byteArrayOf(0, 0, 0, 2, 0, 0, 0, 20) + ByteArray(20) + byteArrayOf(0, 0, 4, 0, 0, 0),
            "deep" to ByteArray(200) { i -> if (i % 2 == 0) 0x30 else (198 - i).coerceIn(0, 127).toByte() },
        ))
    }

    @Test
    fun `ELF seeds are committed`() {
        fun elf(is64: Boolean, le: Boolean) = ElfBuilder(is64, le).rodata("OpenSSL 3.0.1", "AES-256-GCM")
        check(ElfFuzzTest::class.java, "read", mapOf(
            "elf64" to elf(is64 = true, le = true).build(),
            "elf32" to elf(is64 = false, le = true).build(),
            "elf64-be" to elf(is64 = true, le = false).build(),
            "elf32-be" to elf(is64 = false, le = false).build(),
            "many" to elf(is64 = true, le = true).apply { phnumOverride = 0xfffe }.build(),
            "past-end" to elf(is64 = true, le = true).segment(ElfBuilder.PT_LOAD, ElfBuilder.PF_R, ByteArray(8)) { fileSizeOverride = -1 }.build(),
            "phoff" to elf(is64 = true, le = true).apply { phoffOverride = Long.MAX_VALUE }.build(),
        ))
    }

    @Test
    fun `signing block seeds are committed`() {
        val b = SigningBlockBuilder
        val cert = CertBuilder.selfSigned(CertBuilder.ec())
        val v2 = b.schemeValue(listOf(b.signer(listOf(cert), ByteArray(16), listOf(b.ECDSA_SHA256))))
        val attrs = listOf(b.PROOF_OF_ROTATION to b.lineage(listOf(ByteArray(8), ByteArray(8))), b.HYBRID_MIN_SDK to b.intValue(36))
        val v3 = b.schemeValue(listOf(b.signer(listOf(cert), ByteArray(16), listOf(b.ECDSA_SHA256, b.ML_DSA), 28, 35, attrs)))
        val zip = ZipBuilder().add("a", ByteArray(4)).build()
        check(SigBlockFuzzTest::class.java, "read", mapOf(
            "apk-v2-v3" to b.insert(zip, b.block(listOf(b.V2 to v2, b.V3 to v3, b.VERITY_PADDING to ByteArray(12)))),
            "apk-unknown" to b.insert(zip, b.block(listOf(0x1234 to ByteArray(3)))),
            "apk-none" to zip,
            "signers-v2" to v2,
            "signers-v3" to v3,
        ))
    }

    @Test
    fun `HBC seeds are committed`() = check(HbcFuzzTest::class.java, "read", HermesFiles.VERSIONS.flatMap { v ->
        listOf("flow$v" to HermesFiles.binary(v, "flow"), "built$v" to HbcImage(v).build())
    }.toMap() + ("delta99" to HbcImage(99).build().also { b -> for (i in 0 until 8) b[i] = b[i].toInt().inv().toByte() }))

    @Test
    fun `JS seeds are committed`() = check(JsFuzzTest::class.java, "prepare", mapOf(
        "escapes" to "\"a\\n\\r\\t\\b\\f\\v\\0\\u0041\\x42\\/\\\\\\\"\\'\\`\\\n\"",
        "code-point" to "'\\u{1F600}\\u{10FFFF}\\u{110000}\\u{}\\u{'",
        "broken" to "\\uZZ \\x4 \\u12",
        "joins" to "x = \"ab\" + 'cd' +\n  `ef` + y;",
        "negative" to "\\u{-1}",
    ).mapValues { it.value.toByteArray() })

    private fun check(target: Class<*>, method: String, seeds: Map<String, ByteArray>) =
        assertEquals(emptyList(), FuzzSeeds.sync(target, method, seeds))
}
