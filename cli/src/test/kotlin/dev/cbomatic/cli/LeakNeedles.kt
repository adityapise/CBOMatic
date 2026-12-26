package dev.cbomatic.cli

import java.security.MessageDigest
import java.security.interfaces.RSAPrivateCrtKey
import java.util.Base64

/** The leak-canary grep (§10 #6): every form in which a secret could show up in an output, by a name that is safe to print. */
object LeakNeedles {
    /** Raw and encoded key, its secret numbers and each line of its PEM form. */
    fun privateKey(name: String, key: RSAPrivateCrtKey): Map<String, String> = buildMap {
        val pkcs8 = key.encoded
        putAll(encodings("$name PKCS#8", pkcs8))
        // The first 32 bytes: a shortened copy would show as well.
        for ((n, v) in mapOf("d" to key.privateExponent, "p" to key.primeP, "q" to key.primeQ)) {
            putAll(encodings("$name RSA $n", v.toByteArray().dropWhile { it.toInt() == 0 }.take(32).toByteArray()))
            put("$name RSA $n decimal", v.toString().take(40))
        }
        Base64.getEncoder().encodeToString(pkcs8).chunked(PEM_LINE).forEachIndexed { i, l -> put("$name PEM line $i", l) }
        put("PEM header", "-----BEGIN")
    }

    /** A guessable key: raw, encoded, and its hashes (A.15: no hash at all of a low-entropy secret). */
    fun weakKey(name: String, key: ByteArray): Map<String, String> = buildMap {
        putAll(encodings(name, key))
        for (alg in listOf("SHA-256", "SHA-1", "MD5")) {
            val h = MessageDigest.getInstance(alg).digest(key)
            put("$name $alg", hex(h))
            put("$name $alg, first half", hex(h).take(16))
            put("$name $alg base64", Base64.getEncoder().encodeToString(h))
        }
    }

    /** `<needle name> in <file>` for every hit: a failing test must not print the secret either. */
    fun find(needles: Map<String, String>, texts: Map<String, String>): List<String> =
        needles.flatMap { (name, needle) -> texts.filterValues { needle in it }.keys.map { "$name in $it" } }

    private fun encodings(name: String, b: ByteArray): Map<String, String> = mapOf(
        "$name raw" to String(b, Charsets.ISO_8859_1),
        "$name hex" to hex(b),
        "$name HEX" to hex(b).uppercase(),
        "$name base64" to Base64.getEncoder().encodeToString(b),
        "$name base64url" to Base64.getUrlEncoder().withoutPadding().encodeToString(b),
    )

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    private const val PEM_LINE = 64
}
