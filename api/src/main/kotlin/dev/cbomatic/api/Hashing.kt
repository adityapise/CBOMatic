package dev.cbomatic.api

import java.io.InputStream
import java.security.MessageDigest

/** SHA-256 helpers with lower-case hex output. */
public object Hashing {
    private const val H16 = 16

    public fun sha256Hex(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).toHex()

    public fun sha256Hex(text: String): String = sha256Hex(text.toByteArray(Charsets.UTF_8))

    /** Streams [input] through SHA-256 without holding it in memory (input hash, §4.4). */
    public fun sha256Hex(input: InputStream): String {
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(BUFFER)
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            md.update(buf, 0, n)
        }
        return md.digest().toHex()
    }

    /** First 16 lower-case hex characters of SHA-256(UTF-8(text)) (A.2). */
    public fun h16(text: String): String = sha256Hex(text).substring(0, H16)

    public fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private const val BUFFER = 64 * 1024
}
