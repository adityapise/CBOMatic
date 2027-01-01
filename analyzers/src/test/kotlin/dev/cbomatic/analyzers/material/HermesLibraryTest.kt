package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.hermes.HbcImage
import dev.cbomatic.analyzers.material.MaterialTestSupport.scanApk
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.engine.knowledge.KnowledgeLoader
import dev.cbomatic.fixtures.android.FakeContext
import java.time.Duration
import org.junit.jupiter.api.Assertions.assertTimeoutPreemptively
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * Library detection from the string table of a readable Hermes file (board item H04): whole strings only. The groups
 * are proven on the real packages by `src/test/resources/js-libraries/prove.py`.
 */
class HermesLibraryTest {
    private val knowledge = KnowledgeLoader.bundled()
    private val groups = listOf(
        "crypto-js" to listOf("CryptoJS", "WordArray", "BufferedBlockAlgorithm"),
        "jsencrypt" to listOf("default_key_size", "getPrivateKeyB64", "getPublicKeyB64"),
        // The module ids of the webpack development build.
        "jsencrypt" to listOf("./lib/JSEncrypt.js", "./lib/JSEncryptRSAKey.js"),
        "jsrsasign" to listOf("KJUR", "MessageDigest"),
        "node-forge" to listOf("createCipher", "createDecipher", "registerAlgorithm", "getAlgorithm", "ByteStringBuffer"),
        "node-forge" to listOf("ByteStringBuffer", "fullMessageLength", "messageLengthSize"),
        "tweetnacl" to listOf("lowlevel", "setPRNG", "crypto_box_beforenm"),
    )

    private fun libs(bytes: ByteArray): List<LibraryFound> =
        scanApk(mapOf("assets/index.android.bundle" to bytes), FakeContext(knowledge = knowledge)).all<LibraryFound>()

    private fun names(bytes: ByteArray): List<String> = libs(bytes).map { it.name }

    private fun image(version: Int, vararg strings: String, utf16: Boolean = false): ByteArray =
        HbcImage(version).also { image ->
            image.strings = strings.map { HbcImage.Str(it, utf16 = utf16) }
            image.functions = listOf(HbcImage.Fn())
        }.build()

    @Test
    fun `the words of a library in a sentence name nothing`() {
        for (version in HermesFiles.VERSIONS) {
            assertEquals(emptyList(), names(HermesFiles.binary(version, "decoy")), "$version")
        }
    }

    @Test
    fun `every group of whole strings names its library`() {
        for (version in HermesFiles.VERSIONS) {
            for ((library, group) in groups) {
                for (utf16 in listOf(false, true)) {
                    val found = libs(image(version, "global", *group.toTypedArray(), utf16 = utf16)).single()
                    assertEquals(library to group.sorted(), found.name to found.markers, "$version utf16=$utf16")
                }
            }
        }
    }

    @Test
    fun `a group with a string missing or only inside a longer string names nothing`() {
        for (version in HermesFiles.VERSIONS) {
            for ((_, group) in groups) {
                val rest = group.dropLast(1).toTypedArray()
                assertEquals(emptyList(), names(image(version, "global", *rest)), "$version $group")
                assertEquals(emptyList(), names(image(version, "global", *rest, "x.${group.last()}")), "$version $group")
            }
        }
    }

    @Test
    fun `two strings that form a marker only when read together give nothing`() {
        // String storage has no separators: the bytes hold "CryptoJS", "JSEncrypt", "forge.pki" and "KJUR".
        val bytes = image(99, "Crypto", "JS", "Encrypt", "forge.", "pki", "K", "JUR", "WordArray", "BufferedBlockAlgorithm")
        assertEquals(emptyList(), names(bytes))
    }

    @Test
    fun `a library with a group is not named by its older marker alone`() {
        assertEquals(emptyList(), names(image(96, "global", "CryptoJS", "EvpKDF", "JSEncrypt", "forge.pki", "pkcs5.pbkdf2")))
    }

    @Test
    fun `an app with its own registerAlgorithm that calls a cipher is not node-forge`() {
        for (version in HermesFiles.VERSIONS) {
            val app = image(version, "global", "c", "e", "createCipher", "createDecipher", "registerAlgorithm")
            assertEquals(emptyList(), names(app), "$version")
        }
    }

    @Test
    fun `a library without a group is named by a marker that is a whole string`() {
        for (version in HermesFiles.VERSIONS) {
            val found = libs(image(version, "global", "RNRSA", "sha256.hmac ", "xbcrypt.hashSync", "elliptic.ec")).map { it.name to it.markers }
            assertEquals(listOf("elliptic" to listOf("elliptic.ec"), "react-native-rsa" to listOf("RNRSA")), found, "$version")
        }
    }

    @Test
    fun `a file we cannot read keeps the byte search`() {
        val whole = HermesFiles.binary(99, "decoy")
        val newer = HbcImage.patch(whole, 8, 100)
        val cut = whole.copyOf(whole.size - 1)
        val delta = whole.copyOf().also { for (i in 0 until 8) it[i] = it[i].toInt().inv().toByte() }
        for (bytes in listOf(newer, cut, delta)) {
            assertEquals(listOf("crypto-js"), names(bytes))
        }
    }

    @Test
    fun `Salted__ is no marker of crypto-js`() {
        assertEquals(emptyList(), names("var header = 'Salted__';".toByteArray()))
        assertEquals(emptyList(), names(HbcImage.patch(image(99, "global", "Salted__"), 8, 100)))
    }

    @Test
    fun `one million entries on one large range stay fast`() {
        val count = 1_000_000
        val image = HbcImage(99).also {
            it.capacity = 8 shl 20
            val empty = HbcImage.Str("")
            it.strings = listOf(HbcImage.Str("x".repeat(1 shl 20), overflow = true)) + List(count) { empty }
            it.functions = listOf(HbcImage.Fn())
        }
        var bytes = image.build()
        // Every second entry names the large range, the others 8 characters of it, the length of "CryptoJS".
        val table = java.nio.ByteBuffer.wrap(bytes).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        for (i in 1..count) table.putInt(image.smallStrings + 4 * i, if (i % 2 == 0) 255 shl 24 else 8 shl 24)
        assertTimeoutPreemptively(Duration.ofSeconds(20)) { assertEquals(emptyList(), names(bytes)) }
    }
}
