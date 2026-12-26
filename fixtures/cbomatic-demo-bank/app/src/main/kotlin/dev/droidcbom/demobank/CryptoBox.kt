package dev.droidcbom.demobank

import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/** Hard-coded AES key (16 printable bytes, low-entropy; test value) used with AES/ECB (§10 #2). */
object CryptoBox {
    private val KEY = "DemoBank2027Key!".toByteArray(Charsets.UTF_8)

    fun seal(plain: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/ECB/PKCS5Padding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(KEY, "AES"))
        return c.doFinal(plain)
    }
}
