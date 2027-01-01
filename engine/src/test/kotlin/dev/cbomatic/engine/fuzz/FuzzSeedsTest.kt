package dev.cbomatic.engine.fuzz

import dev.cbomatic.engine.ingest.HiddenClassJars
import dev.cbomatic.fixtures.FuzzSeeds
import dev.cbomatic.fixtures.ZipBuilder
import kotlin.test.Test
import kotlin.test.assertEquals

/** The seed corpus of the engine's fuzz targets: where each seed comes from, and that all of them are committed. */
class FuzzSeedsTest {
    @Test
    fun `zip seeds are committed`() = assertEquals(emptyList(), FuzzSeeds.sync(ZipFuzzTest::class.java, "read", zips()))

    @Test
    fun `algorithm seeds are committed`() = assertEquals(emptyList(), FuzzSeeds.sync(AlgFuzzTest::class.java, "parse", algorithms()))

    @Test
    fun `YAML seeds are committed`() = assertEquals(emptyList(), FuzzSeeds.sync(YamlFuzzTest::class.java, "load", packs()))

    @Test
    fun `library seeds are committed`() = assertEquals(emptyList(), FuzzSeeds.sync(LibraryFuzzTest::class.java, "open", libraries()))

    @Test
    fun `IPA seeds are committed`() = assertEquals(emptyList(), FuzzSeeds.sync(IpaFuzzTest::class.java, "open", ipas()))

    private fun ipas(): Map<String, ByteArray> {
        val macho = byteArrayOf(0xCF.toByte(), 0xFA.toByte(), 0xED.toByte(), 0xFE.toByte(), 12, 0, 0, 1)
        val app = "Payload/A.app/"
        fun ipa() = ZipBuilder().add("${app}Info.plist", "bplist00".toByteArray()).add("${app}A", macho, ZipBuilder.STORED)
        return mapOf(
            "plain" to ipa().build(),
            "containers" to ipa().add("${app}PlugIns/E.appex/E", macho).add("${app}PlugIns/E.appex/Frameworks/F.framework/F", macho)
                .add("${app}Watch/W.app/W", macho).add("SwiftSupport/s.dylib", macho).add("iTunesMetadata.plist", macho).build(),
            "link" to ipa().add("${app}l", "../x".toByteArray(), ZipBuilder.STORED) { unixMode = 0xA1FF }.build(),
            "names" to ipa().add("${app}a", macho).add("${app}A/b", macho).add("${app}SC_Info/x", macho).build(),
        )
    }

    private fun libraries(): Map<String, ByteArray> {
        val klass = byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xBA.toByte(), 0xBE.toByte(), 0, 0, 0, 61)
        fun jar(vararg names: String) = ZipBuilder().apply { names.forEach { add(it, klass) } }
        fun aar() = ZipBuilder().add("AndroidManifest.xml", "<manifest/>".toByteArray()).add("classes.jar", jar("a/A.class").build())
        return mapOf(
            "jar" to jar("a/A.class", "module-info.class", "META-INF/versions/9/a/A.class").build(),
            "aar" to aar().add("libs/b.jar", jar("b/B.class").build()).add("assets/c.jar", jar("c/C.class").build()).build(),
            "duplicate-class" to aar().add("libs/a.jar", jar("a/A.class").build()).build(),
            "not-a-class" to jar("a/A.class").add("b/B.class", ByteArray(0)).add("c/C.class", klass.copyOf(2)).build(),
            "bad-jar" to aar().add("libs/x.jar", "not a zip".toByteArray()).build(),
            "names" to jar("../A.class", "/B.class").add("d.txt", klass).add("d.txt", klass).build(),
            "web" to jar("WEB-INF/classes/a/A.class").build(),
            "low-count" to HiddenClassJars.lowCount(),
            "cd-gap" to HiddenClassJars.gap(),
            "trailing-eocd" to HiddenClassJars.trailing(),
            "zip64-conflict" to HiddenClassJars.zip64(),
            "zip64-full-extra" to HiddenClassJars.fullExtra(),
        )
    }

    private fun zips(): Map<String, ByteArray> {
        val text = "hello hello hello".toByteArray()
        val large = ZipBuilder().add("a", text) { zip64 = true; dataDescriptor = true }.build()
        return mapOf(
            "minimal" to ZipBuilder.minimalApk().build(),
            "descriptor" to ZipBuilder().add("a", text) { dataDescriptor = true }.build(),
            "zip64" to ZipBuilder().add("a", text) { zip64 = true }.apply { zip64Eocd = true }.build(),
            "duplicate" to ZipBuilder().add("a", text).add("a", text).build(),
            "names" to ZipBuilder().add("../a", text).add("/b", text).add("c\\d", text).build(),
            "gap" to ZipBuilder().add("a", text).apply { preamble = ByteArray(4); cdGap = ByteArray(8); comment = text }.build(),
            "overlap" to ZipBuilder().add("a", text, ZipBuilder.STORED) { containsNext = true }.add("b", text, ZipBuilder.STORED).build(),
            "encrypted" to ZipBuilder().add("a", text) { flags = flags or ZipBuilder.ENCRYPTED_FLAG }.build(),
            "zip64-huge-size" to ZipBuilder.patchZip64(large,ZipBuilder.ZIP64_CSIZE, Long.MAX_VALUE),
            "neg-offset" to ZipBuilder.patchZip64(large,ZipBuilder.ZIP64_OFFSET, -256),
        )
    }

    private fun algorithms(): Map<String, ByteArray> = mapOf(
        "aes-gcm" to "Cipher.getInstance\nAES/GCM/NoPadding\nkeySize=256\ntagLen=128\nfunctions=encrypt,wrap",
        "aes-bare" to "Cipher.getInstance\nAES",
        "aes-sized" to "Cipher.getInstance\nAES_256/CBC/PKCS7Padding",
        "aes-wrap" to "Cipher.getInstance\nAESWrap\nkeySize=192",
        "des-cfb" to "Cipher.getInstance\nDESede/CFB8/PKCS5Padding\nkeySize=168",
        "rsa-oaep" to "Cipher.getInstance\nRSA/ECB/OAEPWithSHA-256AndMGF1Padding\nkeySize=2048\nmgfDigest=SHA-1",
        "rsa-pkcs1" to "Cipher.getInstance\nRSA/ECB/PKCS1Padding",
        "chacha" to "Cipher.getInstance\nChaCha20/Poly1305/NoPadding",
        "sig-ecdsa" to "Signature.getInstance\nSHA256withECDSAinP1363Format\ncurve=secp256r1",
        "sig-pss" to "Signature.getInstance\nSHA512/256withRSA/PSS",
        "sig-none" to "Signature.getInstance\nNONEwithRSA",
        "kpg-ec" to "KeyPairGenerator.getInstance\nEC\nkeySize=384",
        "xdh" to "KeyAgreement.getInstance\nXDH\ncurve=X448",
        "ml-kem" to "KeyPairGenerator.getInstance\nML-KEM-768",
        "slh-dsa" to "Signature.getInstance\nSLH-DSA-SHAKE-128f",
        "pbkdf2" to "SecretKeyFactory.getInstance\nPBKDF2WithHmacSHA1And8bit\niterations=1000",
        "pbe" to "SecretKeyFactory.getInstance\nPBEWithHmacSHA256AndAES_128",
        "hmac" to "Mac.getInstance\nHmacSHA3-256",
        "hkdf" to "SecretKeyFactory.getInstance\nHKDFWithHmacSHA512",
        "rng" to "SecureRandom.getInstance\nSHA1PRNG",
        "encoding" to "MessageDigest.getInstance\nCRC32",
    ).mapValues { it.value.toByteArray(Charsets.UTF_8) }

    private fun packs(): Map<String, ByteArray> {
        val head = "schemaVersion: 1\npack: { id: t, version: \"1\", date: 2027-01-01, reviewBy: 2027-07-01 }\n"
        return mapOf(
            "valid" to head + "params: { n: 3, r: 0.5 }\nrules:\n" +
                "  - { id: WEAK-DES, match: { base: DES, keySize: { lt: \$params.n } }, status: WEAK_NOW, severity: MEDIUM, actionOwner: vendor-now }\n",
            "nested-match" to head + "rules:\n  - id: SYM-OK\n    match: { any: [ { base: [AES] }, { not: { mode: ecb } } ] }\n" +
                "    severity: INFO\n    severityWhen:\n      - { if: { usage: any }, then: HIGH }\n    actionOwner: none\n    deadline: { deprecated_after: 2030 }\n",
            "annotation" to head + "rules:\n  - { id: A-1, kind: annotation, annotates: { status: [WEAK_NOW] }, source: [x], effective: 2027-02-30 }\n",
            "alias" to head + "rules:\n  - &a { id: X }\n  - *a\n",
            "tags" to "a: !!binary aGk=\nb: !x 1\n? [k]\n: |\n  text\n",
            "scalars" to "- 0x1F\n- .inf\n- -1e3\n- ~\n- true\n- 'q'\n- \"\\u0041\"\n- 99999999999999999999\n",
            "cut-escape" to "- \"\\u",
            "deep-list" to "[".repeat(DEEP),
            "deep-map" to "{a: ".repeat(DEEP),
        ).mapValues { it.value.toByteArray(Charsets.UTF_8) }
    }

    private companion object {
        /** Deep enough to exhaust the default 1 MB thread stack without a depth limit. */
        const val DEEP = 12_000
    }
}
