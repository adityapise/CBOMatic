package dev.cbomatic.analyzers.macho

import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.Usage
import org.junit.jupiter.api.Assertions.assertTimeoutPreemptively
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.function.ThrowingSupplier
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.zip.ZipFile
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class MachoCryptoTest {
    // ---- small programs ----

    /** An import from the library [from] (1 to 15), or 0 and below for the special ones, in the slots [slots]. */
    private class Name(val name: String, val from: Int = 1, val weak: Boolean = false, val slots: List<Int>)

    private val apple = listOf(SYSTEM, SECURITY, CRYPTOKIT, "@rpath/OpenSSL.framework/OpenSSL")

    private fun bind(names: List<Name>, lazy: Boolean = false): ByteArray = Out().apply {
        u8(0x51)
        for (n in names) {
            u8(if (n.from > 0) 0x10 or n.from else 0x30 or (n.from and 15), if (n.weak) 0x41 else 0x40).text(n.name)
            for (slot in n.slots) {
                u8(0x71).uleb(slot * 8L).u8(0x90)
                if (lazy) u8(0)
            }
        }
        u8(0)
    }.bytes()

    /** One import for each name, in the slot and with the stub of its place in the list; [code] gets the address of each. */
    private fun program(
        names: List<Name>, libraries: List<String> = apple, words: Int = names.size, functions: List<Int>? = null,
        change: MachoBuilder.() -> Unit = {}, code: MachoBuilder.(Int) -> Int = { Asm.bl(at(it), stub(it)) },
    ): ByteArray = MachoBuilder().apply {
        dylibs = libraries
        bind = bind(names)
        stubCount = names.flatMap { it.slots }.max() + 1
        this.code = List(words + 1) { Asm.RET }
        this.code = List(words) { code(it) } + Asm.RET
        if (functions != null) {
            var last = -MachoBuilder.TEXT / 4
            starts = Out().apply { functions.forEach { uleb((it - last) * 4L).also { _ -> last = it } } }.u8(0).bytes()
        }
        change()
    }.build()

    private fun names(vararg names: String, from: Int = 1) = names.mapIndexed { i, n -> Name(n, from, slots = listOf(i)) }

    private fun read(bytes: ByteArray, owner: OwnerHint? = null) = MachoCrypto.read(MachoReader().read(bytes), "app.ipa!/App", owner)

    private fun MachoCryptoResult.apis() = findings.map { it.sinkApi }

    // ---- 1, 2: names and libraries ----

    @Test
    fun `a finding says what the name proves and no more`() {
        val hint = OwnerHint.NativeFile("Frameworks/A.framework/A")
        val result = read(program(names("_CC_MD5", "_CCCrypt")), hint)
        val (md5, crypt) = result.findings
        assertEquals(ArgValue.Const("MD5"), md5.rawAlgorithm)
        assertEquals(ArgValue.Runtime, crypt.rawAlgorithm)
        for ((i, f) in result.findings.withIndex()) {
            assertEquals("app.ipa!/App", f.loc.file)
            assertNull(f.loc.symbol)
            assertEquals(MachoBuilder.BASE + MachoBuilder.TEXT + i * 4, f.loc.offset)
            assertEquals(hint, f.componentHint)
            assertEquals(listOf<Any?>(Usage.CALLED, Confidence.MEDIUM, "macho-crypto"), listOf(f.usage, f.confidence, f.analyzer))
            assertEquals(listOf<Any?>(null, null, emptyList<Any>(), emptyMap<String, ArgValue>()), listOf(f.provider, f.purpose, f.flags, f.params))
        }
        assertNull(read(program(names("_CC_MD5"))).findings.single().componentHint)
    }

    @Test
    fun `the table, row by row`() {
        val system = "CC_MD2 MD2, CC_MD4 MD4, CC_MD5 MD5, CC_SHA1 SHA-1, CC_SHA224 SHA-224, CC_SHA256 SHA-256, CC_SHA384 SHA-384, CC_SHA512 SHA-512"
            .split(", ").flatMap { listOf(it, it.replace(" ", "_Init ")) } +
            listOf("CCCrypt ?", "CCCryptorCreate ?", "CCCryptorCreateFromData ?", "CCCryptorCreateWithMode ?", "CCHmac ?", "CCHmacInit ?", "CCKeyDerivationPBKDF PBKDF2 digest=? iterations=?")
        val security = ("CreateRandomKey CreateWithData GeneratePair CreateSignature VerifySignature CreateEncryptedData CreateDecryptedData " +
            "CopyKeyExchangeResult RawSign RawVerify Encrypt Decrypt").split(' ').map { "SecKey$it ?" }
        val hashes = "md2 MD2, md4 MD4, md5 MD5, ripemd160 RIPEMD-160, sha1 SHA-1, sha224 SHA-224, sha256 SHA-256, sha384 SHA-384, sha512 SHA-512, " +
            "sha512_224 SHA-512/224, sha512_256 SHA-512/256, sha3_224 SHA3-224, sha3_256 SHA3-256, sha3_384 SHA3-384, sha3_512 SHA3-512, " +
            "shake128 SHAKE128, shake256 SHAKE256, blake2b512 BLAKE2b-512, blake2s256 BLAKE2s-256, sm3 SM3, whirlpool WHIRLPOOL, chacha20_poly1305 ChaCha20-Poly1305"
        val aes = listOf(128, 192, 256).flatMap { size ->
            "cbc ccm cfb1 cfb8 cfb128 ctr ecb gcm ocb ofb xts".split(' ').filter { it != "xts" || size != 192 }
                .map { "EVP_aes_${size}_$it AES keySize=$size mode=${it.uppercase()}" } +
                listOf("EVP_aes_${size}_wrap AESWrap keySize=$size", "EVP_aes_${size}_wrap_pad AESWrapPad keySize=$size")
        }
        val openssl = "MD2 MD2, MD4 MD4, MD5 MD5, RIPEMD160 RIPEMD-160, SHA1 SHA-1, SHA224 SHA-224, SHA256 SHA-256, SHA384 SHA-384, SHA512 SHA-512".split(", ")
            .flatMap { listOf(it, it.replace(" ", "_Init ")) } +
            hashes.split(", ").map { "EVP_$it" } + aes
        for ((from, rows) in listOf(system, security, null, openssl).withIndex()) {
            if (rows == null) continue
            val findings = read(program(names(*rows.map { "_" + it.substringBefore(' ') }.toTypedArray(), from = from + 1))).findings
            assertEquals(rows, findings.map { it.text() })
        }
    }

    @Test
    fun `Swift types of CryptoKit are recognised by the start of the mangled name`() {
        val rows = """
            3AESO3GCMO AES.GCM AES/GCM/NoPadding
            3AESO7KeyWrapO AES.KeyWrap AESWrap *
            03ChaC4PolyO ChaChaPoly ChaCha20-Poly1305
            4P256O7SigningO P256.Signing ECDSA curve=P-256
            4P256O12KeyAgreementO P256.KeyAgreement ECDH curve=P-256 *
            4P384O7SigningO P384.Signing ECDSA curve=P-384
            4P384O12KeyAgreementO P384.KeyAgreement ECDH curve=P-384 *
            4P521O7SigningO P521.Signing ECDSA curve=P-521
            4P521O12KeyAgreementO P521.KeyAgreement ECDH curve=P-521 *
            10Curve25519O7SigningO Curve25519.Signing Ed25519
            10Curve25519O12KeyAgreementO Curve25519.KeyAgreement X25519
            6SHA256V SHA256 SHA-256
            6SHA384V SHA384 SHA-384
            6SHA512V SHA512 SHA-512
            8SHA3_256V SHA3_256 SHA3-256 *
            8SHA3_384V SHA3_384 SHA3-384 *
            8SHA3_512V SHA3_512 SHA3-512 *
            8InsecureO3MD5V Insecure.MD5 MD5
            8InsecureO4SHA1V Insecure.SHA1 SHA-1
            4HMACV HMAC HMAC digest=?
            4HKDFV HKDF HKDF digest=? *
            4HPKEO HPKE HPKE *
            8MLKEM768O MLKEM768 ML-KEM-768
            9MLKEM1024O MLKEM1024 ML-KEM-1024 *
            7MLDSA65O MLDSA65 ML-DSA-65
            7MLDSA87O MLDSA87 ML-DSA-87 *
            13SecureEnclaveO8MLKEM768O SecureEnclave.MLKEM768 ML-KEM-768 *
            13SecureEnclaveO9MLKEM1024O SecureEnclave.MLKEM1024 ML-KEM-1024 *
            13SecureEnclaveO7MLDSA65O SecureEnclave.MLDSA65 ML-DSA-65 *
            13SecureEnclaveO7MLDSA87O SecureEnclave.MLDSA87 ML-DSA-87 *
            13SecureEnclaveO4P256O7SigningO SecureEnclave.P256.Signing ECDSA curve=P-256 *
            13SecureEnclaveO4P256O12KeyAgreementO SecureEnclave.P256.KeyAgreement ECDH curve=P-256 *
            19XWingMLKEM768X25519O XWingMLKEM768X25519 XWingMLKEM768X25519
        """.trimIndent().lines()
        val findings = read(program(names(*rows.map { "_\$s9CryptoKit${it.substringBefore(' ')}5thingyyF" }.toTypedArray(), from = 3))).findings
        assertEquals(rows.map { "CryptoKit." + it.substringAfter(' ').removeSuffix(" *") }, findings.map { it.text() })
        // The star marks names that no file of ours has shown.
        val derived = MachoApis.rows.filter { it.derived }.map { it.api }.toSet()
        assertEquals(rows.filter { it.endsWith("*") }.map { "CryptoKit." + it.split(' ')[1] }.toSet(), derived)
        assertEquals(rows.size, MachoApis.rows.count { it.library == MachoLibrary.CRYPTOKIT })
    }

    @Test
    fun `every row has the page that proves it, and none joins a hash or a key size`() {
        assertTrue(MachoApis.rows.size > 100)
        for (row in MachoApis.rows) {
            assertTrue(Regex("https://(developer\\.apple\\.com|docs\\.openssl\\.org|keith\\.github\\.io|github\\.com/apple-oss-distributions)/\\S+").matches(row.source), row.api)
            assertTrue("keySize" !in row.params || row.api.startsWith("EVP_aes_"), row.api)
            assertTrue(row.params["digest"].let { it == null || it == ArgValue.Runtime }, row.api)
            assertTrue(row.library == MachoLibrary.CRYPTOKIT || "NoPadding" !in row.algorithm.orEmpty() && "padding" !in row.params, row.api)
        }
    }

    @Test
    fun `the library decides, not the name alone`() {
        fun apis(library: String, vararg names: String) = read(program(names(*names), listOf(library))).apis()
        val gcm = "_\$s9CryptoKit3AESO3GCMO4sealF"
        // Our own function with the name of Apple's, also in a library that is only called like a system one.
        for (own in listOf("@rpath/Own.framework/Own", "@rpath/Security.framework/Security", "@rpath/libSystem.B.dylib", "/usr/lib/libz.dylib", "@rpath/libmyssl.dylib", "@rpath/ssl.kit/Other")) {
            assertEquals(emptyList(), apis(own, "_CCCrypt", "_CC_MD5", "_SecKeyDecrypt", "_SHA256", gcm), own)
        }
        val openssl = listOf(
            "@rpath/OpenSSL.framework/OpenSSL", "@rpath/BoringSSL.framework/BoringSSL", "@rpath/libcrypto.3.dylib", "@rpath/libssl.1.1.dylib",
            "@executable_path/crypto", "/opt/lib/libboringssl.dylib",
        )
        for (library in openssl) assertEquals(listOf("SHA256"), apis(library, "_CCCrypt", "_SHA256", "_CC_MD5", gcm), library)
        assertEquals(listOf("CCCrypt"), apis(SYSTEM, "_CCCrypt", "_SHA256", "_SecKeyDecrypt", gcm))
        assertEquals(listOf("SecKeyDecrypt"), apis(SECURITY, "_CCCrypt", "_SHA256", "_SecKeyDecrypt", gcm))
        assertEquals(listOf("CryptoKit.AES.GCM"), apis(CRYPTOKIT, "_CCCrypt", "_SHA256", "_SecKeyDecrypt", gcm))
    }

    @Test
    fun `a flat import has low confidence, and the program itself is no library`() {
        val found = read(program(names("_CC_MD5", "_SHA256", from = MachoImport.FLAT))).findings
        assertEquals(listOf("CC_MD5" to Confidence.LOW, "SHA256" to Confidence.LOW), found.map { it.sinkApi to it.confidence })
        for (from in listOf(MachoImport.SELF, MachoImport.MAIN_PROGRAM, MachoImport.WEAK_LOOKUP)) {
            val bytes = program(names("_CC_MD5", from = from))
            val file = MachoReader().read(bytes)
            assertEquals(listOf("_CC_MD5" to from), assertNotNull(file.image?.code).uses.map { it.slot.import.name to it.slot.import.ordinal })
            assertEquals(emptyList(), read(bytes).findings, "$from")
        }
    }

    // ---- 4, 5, 6: calls, and what is not one ----

    @Test
    fun `a load is no call, and descriptors, digests and constants are none either`() {
        val loaded = read(program(names("_CC_SHA256", "_CC_MD5"), words = 3) { i ->
            when (i) {
                0 -> Asm.adrp(at(0), 8, dataAddress)
                1 -> Asm.ldr(8, 8, dataAddress)
                else -> Asm.b(at(2), stub(1))
            }
        })
        assertEquals(listOf("CC_MD5"), loaded.apis())
        assertEquals(listOf("CC_SHA256"), loaded.withoutCall)
        assertEquals(listOf("CC_SHA256 0 1", "CC_MD5 1 0"), loaded.imports.map { "${it.api} ${it.calls} ${it.loads}" })

        // Even with a call, which no compiler writes.
        val data = names("_\$s9CryptoKit3AESO3GCMO5NonceVMn", "_\$s9CryptoKit6SHA256VAA12HashFunctionAAMc", "_\$s9CryptoKit12SHA256DigestVMa", from = 3)
        val result = read(program(data + Name("_kSecAttrKeyTypeRSA", 2, slots = listOf(3))))
        assertEquals(emptyList(), result.findings)
        assertEquals(emptyList(), result.withoutCall)
        assertEquals(listOf(MachoCryptoRole.DATA, MachoCryptoRole.DATA, MachoCryptoRole.NOT_IN_TABLE, MachoCryptoRole.DATA), result.imports.map { it.role })
    }

    @Test
    fun `helpers and names without a row are listed, other names are not`() {
        val system = "_CC_MD5_Update _CC_SHA256_Final _CCCryptorUpdate _CCCryptorRelease _CCRandomGenerateBytes _CCNew _malloc _CCa".split(' ')
        val security = "_SecItemAdd _SecRandomCopyBytes _SecTrustEvaluateWithError _other".split(' ')
        val openssl = "_SHA256_Update _SHA256_Transform _EVP_EncryptInit_ex _RAND_bytes".split(' ')
        var slot = 0
        val all = listOf(system to 1, security to 2, openssl to 4).flatMap { (names, from) -> names.map { Name(it, from, slots = listOf(slot++)) } }
        val result = read(program(all))
        assertEquals(emptyList(), result.findings)
        val listed = result.imports.groupBy({ it.role }, { it.import.name })
        assertEquals(setOf(MachoCryptoRole.HELPER, MachoCryptoRole.NOT_IN_TABLE), listed.keys)
        assertEquals(system.take(5) + security.take(2) + listOf("_SHA256_Update", "_RAND_bytes"), listed[MachoCryptoRole.HELPER])
        assertEquals(listOf("_CCNew", "_SecTrustEvaluateWithError", "_SHA256_Transform", "_EVP_EncryptInit_ex"), listed[MachoCryptoRole.NOT_IN_TABLE])
        assertTrue(result.imports.all { it.api == null && it.calls == 1 })
    }

    @Test
    fun `weak and lazy imports are called too, and one import may have two slots`() {
        val lazy = listOf(Name("_CC_SHA1", slots = listOf(1)))
        val names = listOf(Name("_\$s9CryptoKit8MLKEM768O3keyF", 3, weak = true, slots = listOf(0)), Name("_CCHmac", slots = listOf(2, 3)))
        val result = read(program(names, words = 4, change = { this.lazy = bind(lazy, lazy = true) }))
        assertEquals(listOf("CryptoKit.MLKEM768", "CC_SHA1", "CCHmac", "CCHmac"), result.apis())
        assertEquals(mapOf("CryptoKit.MLKEM768" to (true to 1), "CC_SHA1" to (false to 1), "CCHmac" to (false to 2)),
            result.imports.associate { it.api.orEmpty() to (it.import.weak to it.calls) })
    }

    @Test
    fun `one finding for each function, but every call where the algorithm is an argument`() {
        val names = names("_CC_MD5", "_CCCrypt") + names("_\$s9CryptoKit3AESO3GCMO4sealF", "_\$s9CryptoKit3AESO3GCMO4openF", from = 3)
            .mapIndexed { i, n -> Name(n.name, n.from, slots = listOf(i + 2)) }
        // Function 1: words 0 to 7, function 2: from word 8.
        val order = listOf(0, 1, 0, 1, 2, 3, 0, 2, 3, 0, 1, 2)
        fun calls(functions: List<Int>?) = read(program(names, words = order.size, functions = functions) { Asm.bl(at(it), stub(order[it])) })
            .findings.map { "${it.sinkApi.removePrefix("CryptoKit.")} ${(assertNotNull(it.loc.offset) - MachoBuilder.BASE - MachoBuilder.TEXT) / 4}" }
        assertEquals("CC_MD5 0, CCCrypt 1, CCCrypt 3, AES.GCM 4, AES.GCM 8, CC_MD5 9, CCCrypt 10", calls(listOf(0, 8)).joinToString())
        // Without function starts no two calls are known to be in one function.
        assertEquals(order.size, calls(null).size)
    }

    @Test
    fun `the lookup of a type counts only beside another call into CryptoKit`() {
        val names = names(
            "_\$s9CryptoKit6SHA384VMa", "_\$s9CryptoKit12SymmetricKeyVMa", "_\$s9CryptoKit12HashFunctionPxycfCTj", "_\$s9CryptoKit6SHA256VMa", from = 3,
        )
        // Functions of two calls: SHA384 beside a lookup only, then beside a real call; SHA256 always alone.
        val order = listOf(0, 1, 0, 2, 3, 3, 3, 1)
        fun result(functions: List<Int>?) = read(program(names, words = order.size, functions = functions) { Asm.bl(at(it), stub(order[it])) })
        fun MachoCryptoResult.text() =
            findings.map { "${it.sinkApi} ${(assertNotNull(it.loc.offset) - MachoBuilder.BASE - MachoBuilder.TEXT) / 4} ${it.confidence}" }
        val known = result(listOf(0, 2, 4, 6))
        assertEquals(listOf("CryptoKit.SHA384 2 MEDIUM", "CryptoKit.SHA256 4 LOW"), known.text())
        assertEquals(listOf(2L, 2L), listOf(known.findingCount, known.typeLookups))
        assertEquals(emptyList(), known.withoutCall)
        // Where functions are not known, no call is known to be beside another.
        val unknown = result(null)
        assertEquals(listOf("CryptoKit.SHA384 0 LOW", "CryptoKit.SHA256 4 LOW"), unknown.text())
        assertEquals(listOf(2L, 3L), listOf(unknown.findingCount, unknown.typeLookups))
    }

    // ---- 5: facts ----

    @Test
    fun `an encrypted program has unknown calls, not none`() {
        val result = read(program(names("_CC_MD5"), change = { encryption = Triple(MachoBuilder.TEXT, 0x100, 1) }))
        assertEquals(MachoCodeState.ENCRYPTED, result.code)
        assertEquals(emptyList(), result.findings)
        val import = result.imports.single()
        assertEquals(listOf<Any?>("CC_MD5", null, null), listOf(import.api, import.calls, import.loads))
        assertNull(result.withoutCall)
        assertTrue(result.importsComplete)
    }

    @Test
    fun `what could not be read is said`() {
        assertEquals(MachoCodeState.READ, read(program(names("_CC_MD5"))).code)
        // A call into the stubs that reaches none.
        assertEquals(MachoCodeState.PARTIAL, read(program(names("_CC_MD5"), words = 2) { Asm.bl(at(it), stub(0) + it * 4) }).code)
        val broken = read(program(names("_CC_MD5"), change = { bind = checkNotNull(bind).let { it.copyOf(it.size - 1) } + 0xf0.toByte() }))
        assertEquals(false to listOf("CC_MD5"), broken.importsComplete to broken.apis())
        val nothing = read(ByteArray(100))
        assertEquals(listOf<Any?>(MachoCodeState.NOT_READ, false, null), listOf(nothing.code, nothing.importsComplete, nothing.withoutCall))
    }

    @Test
    fun `an import from a library without a readable name is a gap`() {
        // The offset of the name points past the command.
        val nameless: MachoBuilder.() -> Unit = { extra += MachoBuilder.command(0xc, Out().u32(9999, 2, 0x10000, 0x10000).bytes()) }
        val gap = read(program(names("_CC_MD5") + Name("_CCCrypt", 2, slots = listOf(1)), listOf(SYSTEM), change = nameless))
        assertEquals(listOf("CC_MD5"), gap.apis())
        assertEquals(listOf<Any>(MachoCodeState.READ, false), listOf(gap.code, gap.importsComplete))
        assertTrue(read(program(names("_CC_MD5"), listOf(SYSTEM), change = nameless)).importsComplete, "nothing comes from it")
    }

    @Test
    fun `names with equal hash codes cost no more than others`() {
        val count = 1 shl 14
        val names = List(count) { i -> Name("_CC" + (0 until 14).joinToString("") { if (i shr it and 1 == 0) "Aa" else "BB" }, slots = listOf(i)) }
        assertEquals(1, names.map { it.name.hashCode() }.toSet().size)
        val file = MachoReader().read(program(names, words = 100_000, change = { dataPages = 32 }) { Asm.bl(at(it), stub(it % count)) })
        assertEquals(emptyList(), file.problems)
        val result = assertTimeoutPreemptively(Duration.ofSeconds(5), ThrowingSupplier { MachoCrypto.read(file, "App", null) })
        assertEquals(count to 100_000, result.imports.size to result.imports.sumOf { it.calls!! })
    }

    @Test
    fun `other parts of a universal file are named`() {
        val arm = program(names("_CC_MD5"))
        val fat = MachoBuilder.fat(listOf(MachoBuilder.Companion.Slice(0x01000007, 3, ByteArray(64)), MachoBuilder.Companion.Slice(0x0100000c, 0, arm)))
        val result = read(fat)
        assertEquals(read(arm).findings, result.findings)
        assertEquals(listOf(MachoArch.X86_64), result.slicesNotAnalysed.map { it.arch })
        assertTrue(read(arm).slicesNotAnalysed.isEmpty())
    }

    @Test
    fun `a million calls keep ten thousand findings and every algorithm`() {
        val names = names("_CCCrypt", "_CC_MD5", "_CC_SHA1")
        val last = 1_000_000
        val result = read(program(names, words = last + 1) { Asm.bl(at(it), stub(if (it == last) 1 else 0)) })
        assertEquals(1_000_001L, result.findingCount)
        assertEquals(MachoCrypto.MAX_FINDINGS, result.findings.size)
        assertEquals("CC_MD5", result.findings.last().sinkApi)
        assertEquals(result.findings.sortedBy { it.loc.offset }, result.findings)
        assertEquals(listOf(1_000_000, 1, 0), result.imports.map { it.calls })
        assertEquals(listOf("CC_SHA1"), result.withoutCall)
    }

    @Test
    fun `a long name stays out of the finding`() {
        val long = "x".repeat(MachoReader.MAX_NAME - 100)
        val result = read(program(names("_\$s9CryptoKit6SHA256V$long", "_\$s9CryptoKit$long", from = 3) + Name("_CC_SHA1$long", 1, slots = listOf(2))))
        assertEquals(listOf("CryptoKit.SHA256 SHA-256"), result.findings.map { it.text() })
        assertEquals(listOf("CryptoKit.SHA256", null, null), result.imports.map { it.api })
    }

    // ---- the test app, against ANSWERS.md ----

    @Test
    fun `the test app gives its answer key in all three builds`() {
        val swift = "AES.GCM ChaChaPoly P256.Signing Curve25519.KeyAgreement SHA256 Insecure.MD5 MLKEM768 MLDSA65 XWingMLKEM768X25519"
        val c = "4070 CCCrypt, 419c CCCrypt, 4274 CCCrypt, 4324 CCCryptorCreate, 442c CCCryptorCreate, 44dc CC_MD5, 4548 CC_SHA1, 45cc CCHmac, 4660 CCKeyDerivationPBKDF, "
        for ((build, rest) in listOf(
            "a" to "4758 SecKeyCreateRandomKey, 487c SecKeyCreateRandomKey, 48f8 CC_SHA512 | 8140 8478 85c8 8860 8af0 8d1c 9160 93fc 9648",
            "b" to "4734 SecKeyCreateRandomKey, 4834 SecKeyCreateRandomKey, 48b0 CC_SHA512 | 8108 8440 8590 8828 8ab8 8ce4 9128 93c4 9610",
            "c" to "4734 SecKeyCreateRandomKey, 4834 SecKeyCreateRandomKey, 48b0 CC_SHA512 | 8038 8328 8478 86c4 88d4 8ac4 8dd4 9088 92d4",
        )) {
            val app = read(MachoFilesTest.binary(build, MachoFilesTest.APP))
            val expected = (c + rest.substringBefore(" |")).split(", ") +
                rest.substringAfter("| ").split(' ').zip(swift.split(' ')) { at, type -> "$at CryptoKit.$type" }
            assertEquals(expected, app.findings.map { "${(assertNotNull(it.loc.offset) - MachoBuilder.BASE).toString(16)} ${it.sinkApi}" }, build)
            assertEquals(listOf<Any?>(MachoCodeState.READ, true, emptyList<String>()), listOf(app.code, app.importsComplete, app.withoutCall), build)
            val kit = read(MachoFilesTest.binary(build, MachoFilesTest.KIT))
            // SHA-384 twice: CC_SHA384 (F01), and the type SHA384 of CryptoKit in the function of the HMAC (F03). A second
            // function, made by the compiler, only looks the type up. The hash is not joined to the HMAC.
            assertEquals("CC_SHA384 SHA-384, CCCrypt ?, CryptoKit.SHA384 SHA-384, CryptoKit.HMAC HMAC digest=?",
                kit.findings.joinToString { it.text() }, build)
            // In S05 and S06 the lookup of SHA256 and MD5 is beside the calls of HashFunction.
            assertEquals(listOf(0L, 1L), listOf(app.typeLookups, kit.typeLookups), build)
            assertTrue((app.findings + kit.findings).all { it.confidence == Confidence.MEDIUM }, build)
        }
    }

    @Test
    fun `the symbol table is not used`() {
        val bytes = MachoFilesTest.binary("b", MachoFilesTest.APP)
        val plain = read(bytes)
        val file = SliceBytes(bytes, 0, bytes.size)
        var at = 32
        while (file.s32(at) != 2) at += file.s32(at + 4)
        // LC_SYMTAB with its places and counts set to zero.
        for (i in at + 8 until at + 24) bytes[i] = 0
        assertEquals(21, plain.findings.size)
        assertEquals(plain.findings, read(bytes).findings)
    }

    /** Only with `CBOMATIC_IOS_PUBLIC`, as in [MachoFilesTest]: counts of a separate reader and of `llvm-objdump`. */
    @Test
    fun `the public apps`() {
        val folder = System.getenv("CBOMATIC_IOS_PUBLIC")?.let { Path.of(it) }
        assumeTrue(folder != null && Files.exists(folder.resolve("SideStore.ipa")))
        fun result(ipa: String, entry: String) = ZipFile(folder!!.resolve("$ipa.ipa").toFile()).use { zip ->
            zip.getInputStream(zip.getEntry("Payload/$ipa.app/$entry")).readBytes()
        }.let(::read)
        fun MachoCryptoResult.calls() = imports.filter { it.api != null && it.calls != 0 }.groupBy { it.api!! }
            .map { (api, imports) -> "$api ${imports.sumOf { it.calls!! }}" }.sorted().joinToString()
        val side = result("SideStore", "SideStore")
        assertEquals(
            "CCKeyDerivationPBKDF 3, CC_SHA1 2, CryptoKit.AES.GCM 13, CryptoKit.Curve25519.KeyAgreement 4, CryptoKit.Curve25519.Signing 4, CryptoKit.HMAC 7, " +
                "CryptoKit.Insecure.SHA1 16, CryptoKit.P256.Signing 1, CryptoKit.P384.Signing 39, CryptoKit.P521.Signing 1, CryptoKit.SHA256 46, CryptoKit.SHA384 6, " +
                "EVP_chacha20_poly1305 2, EVP_sha1 3, EVP_sha256 3, SecKeyCreateWithData 2",
            side.calls(),
        )
        assertEquals(listOf(96L, 17L), listOf(side.findingCount, side.typeLookups))
        assertEquals(listOf("CC_SHA256", "CryptoKit.SHA512"), side.withoutCall)
        assertEquals("EVP_sha256 1, SHA1 1, SHA256 1", result("LiveContainer", "Frameworks/ZSign.dylib").calls())
        val ui = result("LiveContainer", "Frameworks/LiveContainerSwiftUI.framework/LiveContainerSwiftUI")
        assertEquals("CryptoKit.SHA256 5" to 4, ui.calls() to ui.findings.size)
        val shared = result("LiveContainer", "Frameworks/LiveContainerShared.framework/LiveContainerShared")
        assertEquals(emptyList<AlgorithmUse>() to listOf("SecKeyCreateRandomKey", "SecKeyCreateWithData", "SecKeyGeneratePair"), shared.findings to shared.withoutCall)
    }

    /** `EVP_aes_128_cbc AES keySize=128 mode=CBC`, with `?` for what is not determined. */
    private fun AlgorithmUse.text(): String {
        fun ArgValue.text() = if (this is ArgValue.Const) v else if (this == ArgValue.Runtime) "?" else toString()
        return (listOf(sinkApi, rawAlgorithm.text()) + params.map { (key, value) -> "$key=${value.text()}" }).joinToString(" ")
    }

    private companion object {
        const val SYSTEM = "/usr/lib/libSystem.B.dylib"
        const val SECURITY = "/System/Library/Frameworks/Security.framework/Security"
        const val CRYPTOKIT = "/System/Library/Frameworks/CryptoKit.framework/CryptoKit"
    }
}
