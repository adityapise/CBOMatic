package dev.cbomatic.analyzers.fuzz

import dev.cbomatic.analyzers.hermes.HbcAssembler
import dev.cbomatic.analyzers.hermes.HbcImage
import dev.cbomatic.analyzers.macho.Asm
import dev.cbomatic.analyzers.macho.MachoBuilder
import dev.cbomatic.analyzers.macho.Out
import dev.cbomatic.analyzers.manifest.ResourceBombs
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
        "equal-strings" to ResourceBombs.xml(ResourceBombs.storedPool(1_500)),
        "nesting" to ResourceBombs.nestedElements(300),
        // Far below LIMIT-TABLE-ENTRIES, which it never reaches (ResourceBombTest does): it gives the fuzzer shared entries.
        "shared-entries" to ResourceBombs.table(2, 1_000),
        "two-pools" to ResourceBombs.twoPools(),
        "spare-bytes-loop" to ResourceBombs.loopBehindTable(),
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
    fun `Mach-O seeds are committed`() {
        fun macho(change: MachoBuilder.() -> Unit) = MachoBuilder().apply {
            code = List(4) { Asm.RET }
            code = listOf(Asm.bl(at(0), stub(0)), Asm.adrp(at(1), 8, dataAddress), Asm.ldr(8, 8, dataAddress), Asm.b(at(3), stub(1)))
            starts = Out().uleb(MachoBuilder.TEXT.toLong()).uleb(8).u8(0).bytes()
            change()
        }.build()
        val old = macho {}
        fun chained(format: Int, pointers: Int) = macho {
            chain(listOf(MachoBuilder.Import("_one"), MachoBuilder.Import("_two", -2, true)), format = format, pointers = pointers)
            data[0] = MachoBuilder.bound(0, 8)
            data[8] = MachoBuilder.bound(1, 8)
            data[16] = MachoBuilder.rebased(MachoBuilder.TEXT.toLong())
        }
        check(MachoFuzzTest::class.java, "read", mapOf(
            "opcodes" to old,
            "lazy" to macho { lazy = Out().u8(0x71).uleb(16).u8(0x11, 0x40).text("_c").u8(0xc0, 3, 8, 0, 0, 0, 0).bytes() },
            // One slot that the first table fills, and one that it does not.
            "weak" to macho { weak = Out().u8(0x71).uleb(8).u8(0x40).text("_w").u8(0x90, 0x90, 0).bytes() },
            "chained1" to chained(1, 6),
            "chained2" to chained(2, 2),
            "chained3" to chained(3, 6),
            "encrypted" to macho { encryption = Triple(MachoBuilder.TEXT, 0x100, 1) },
            "data-in-code" to macho { dataInCode = Out().u32(MachoBuilder.TEXT + 4).u16(4, 1).bytes() },
            "fat" to MachoBuilder.fat(listOf(MachoBuilder.Companion.Slice(0x01000007, 3, ByteArray(64)), MachoBuilder.Companion.Slice(0x0100000c, 0, old))),
            "repeat" to macho { bind = Out().raw(checkNotNull(bind).copyOf(18)).u8(0xc0).uleb(-1).uleb(-8).bytes() },
        ))
    }

    @Test
    fun `seeds with crypto names are committed`() {
        /** Library and name of each import; every stub is called, and the first slot is loaded. */
        fun program(vararg names: Pair<Int, String>, change: MachoBuilder.() -> Unit = {}) = MachoBuilder().apply {
            dylibs = listOf(
                "/usr/lib/libSystem.B.dylib", "/System/Library/Frameworks/Security.framework/Security",
                "/System/Library/Frameworks/CryptoKit.framework/CryptoKit", "@rpath/libcrypto.3.dylib",
            )
            stubCount = names.size
            bind = Out().u8(0x51, 0x71).uleb(0).apply {
                for ((from, name) in names) u8(if (from > 0) 0x10 or from else 0x30 or (from and 15), 0x40).text(name).u8(0x90)
            }.u8(0).bytes()
            code = List(names.size + 2) { Asm.RET }
            code = names.indices.map { Asm.bl(at(it), stub(it)) } + Asm.adrp(at(names.size), 8, dataAddress) + Asm.ldr(8, 8, dataAddress)
            starts = Out().uleb(MachoBuilder.TEXT.toLong()).uleb(8).u8(0).bytes()
            change()
        }.build()
        val c = arrayOf(1 to "_CCCrypt", 1 to "_CC_MD5", 1 to "_CC_MD5_Update", 2 to "_SecKeyCreateSignature", 4 to "_EVP_aes_128_cbc", -2 to "_CC_SHA1")
        val swift = listOf("3AESO3GCMO4sealF", "6SHA256VMa", "12SHA256DigestVMa", "4P256O7SigningOMn").map { 3 to "_\$s9CryptoKit$it" }.toTypedArray()
        check(MachoCryptoFuzzTest::class.java, "read", mapOf(
            "c" to program(*c),
            "swift" to program(*swift),
            "encrypted" to program(*c) { encryption = Triple(MachoBuilder.TEXT, 0x100, 1) },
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
    fun `HBC code seeds are committed`() = check(HbcCodeFuzzTest::class.java, "read", HermesFiles.VERSIONS.flatMap { v ->
        val asm = HbcAssembler(v)
        val handled = HbcImage.Fn(code = asm.ins("Mov", 0, 0) + asm.ins("Ret", 0), handlers = listOf(Triple(0, 3, 3)), large = v != 96)
        val built = asm.image(*listOfNotNull(asm.switch(18, 20), handled, if (v == 96) null else asm.stringSwitch(1 to 18)).toTypedArray())
        listOf("built$v" to built.build()) + listOf("flow", "join", "switch").map { "$it$v" to HermesFiles.binary(v, it) }
    }.toMap())

    @Test
    fun `HBC literal seeds are committed`() = check(HbcLiteralsFuzzTest::class.java, "read", HermesFiles.VERSIONS.flatMap { v ->
        val asm = HbcAssembler(v)
        val array = asm.ins("NewArrayWithBuffer", 0, 3, 3, 0)
        val handled = HbcImage.Fn(code = array + asm.ins("Ret", 0), handlers = listOf(Triple(0, array.size, array.size)), large = v != 96)
        val objects = if (v == 96) {
            asm.ins("NewObjectWithBuffer", 0, 1, 1, 0, 0)
        } else {
            asm.ins("NewObjectWithBuffer", 0, 0, 0)
        }
        val built = asm.image(handled, HbcImage.Fn(code = objects + asm.ins("Ret", 0), registers = 9))
        // Null, true, int 1; the key is string 0.
        built.values = byteArrayOf(0x01, 0x11, 0x71, 1, 0, 0, 0)
        built.objectValues = built.values
        built.keys = byteArrayOf(0x51, 0, 0)
        built.shapes = listOf(0 to 1)
        listOf("built$v" to built.build()) + listOf("values", "crypto", "metro").map { "$it$v" to HermesFiles.binary(v, it) }
    }.toMap())

    @Test
    fun `HBC dataflow seeds are committed`() = check(HbcDataflowFuzzTest::class.java, "read", HermesFiles.VERSIONS.flatMap { v ->
        val names = listOf("crypto", "join-O0", "metro", "switch", "traps", "values", "values-O0") + if (v == 96) emptyList() else listOf("classes")
        names.map { "${it.lowercase()}$v" to HermesFiles.binary(v, it) }
    }.toMap())

    @Test
    fun `HBC module seeds are committed`() = check(HbcModulesFuzzTest::class.java, "read", HermesFiles.VERSIONS.flatMap { v ->
        listOf("metro", "metro-O0", "metro2", "metro2-O0", "metrotraps", "metrotraps-O0", "interop", "interop-O0")
            .map { "${it.lowercase()}$v" to HermesFiles.binary(v, it) }
    }.toMap() + HermesFiles.VERSIONS.associate { v ->
        "rules$v" to java.io.File("src/test/resources/js-libraries/own/$v-rules.hbc").readBytes()
    })

    @Test
    fun `HBC soundness seeds are committed`() = check(HbcSoundnessFuzzTest::class.java, "run", listOf(3, 37, 101).associate { step ->
        "step$step" to ByteArray(300) { (it * step).toByte() }
    } + ("short" to byteArrayOf(1)))

    @Test
    fun `JS seeds are committed`() = check(JsFuzzTest::class.java, "prepare", mapOf(
        "escapes" to "\"a\\n\\r\\t\\b\\f\\v\\0\\u0041\\x42\\/\\\\\\\"\\'\\`\\\n\"",
        "code-point" to "'\\u{1F600}\\u{10FFFF}\\u{110000}\\u{}\\u{'",
        "broken" to "\\uZZ \\x4 \\u12",
        "joins" to "x = \"ab\" + 'cd' +\n  `ef` + y;",
        "negative" to "\\u{-1}",
    ).mapValues { it.value.toByteArray() })

    @Test
    fun `class name seeds are committed`() {
        fun cls(name: String) = byteArrayOf(-54, -2, -70, -66, 0, 0, 0, 61, 0, 3, 1, 0, name.length.toByte()) +
            name.toByteArray() + byteArrayOf(7, 0, 1, 0, 33, 0, 2)
        check(ClassFileNameFuzzTest::class.java, "read", mapOf(
            "plain" to cls("com/bank/A"),
            "wide" to byteArrayOf(-54, -2, -70, -66, 0, 0, 0, 61, 0, 5, 5, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 65, 7, 0, 3, 0, 33, 0, 4),
            "pool-claim" to cls("A").also { it[8] = -1; it[9] = -1 },
            "len-claim" to cls("A").also { it[11] = -1; it[12] = -1 },
        ))
    }

    @Test
    fun `key text seeds are committed`() {
        val n = "w".repeat(86)
        check(KeyTextFuzzTest::class.java, "read", mapOf(
            "jwk" to """{"keys":[{"kty":"RSA","n":"$n","e":"AQAB","d":"AQAB","x":[1,true,null,"\\u0041"]}]}""",
            "xml" to "<?xml version=\"1.0\"?><!-- c --><a:r x='1'><RSAKeyValue><Modulus>$n==</Modulus><Exponent>AQAB</Exponent><D/></RSAKeyValue></a:r>",
            "deep" to "{\"a\":".repeat(100) + "<a>".repeat(100),
            "doctype" to "<!DOCTYPE r [<!ENTITY x \"y\">]><RSAKeyValue>&x;</RSAKeyValue>",
        ).mapValues { it.value.toByteArray() })
    }

    @Test
    fun `property list seeds are committed`() {
        fun pair(name: String) = checkNotNull(javaClass.getResourceAsStream("/plist/$name")).use { it.readBytes() }
        val app = "<dict><key>MinimumOSVersion</key><string>9.0</string><key>NSAppTransportSecurity</key><dict>" +
            "<key>NSExceptionDomains</key><dict><key>10.0.0.1</key><dict/></dict><key>NSPinnedDomains</key><dict>" +
            "<key>example.com</key><dict><key>NSPinnedCAIdentities</key><array><dict><key>SPKI-SHA256-BASE64</key>" +
            "<string>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</string></dict></array></dict></dict></dict></dict>"
        check(BinaryPlistFuzzTest::class.java, "read", listOf("rich", "livecontainer").associateWith { pair("$it.bplist") })
        check(XmlPlistFuzzTest::class.java, "read", mapOf(
            "rich" to pair("rich.xml"),
            "app" to "<plist version=\"1.0\">$app</plist>".toByteArray(),
        ))
    }

    private fun check(target: Class<*>, method: String, seeds: Map<String, ByteArray>) =
        assertEquals(emptyList(), FuzzSeeds.sync(target, method, seeds))
}
