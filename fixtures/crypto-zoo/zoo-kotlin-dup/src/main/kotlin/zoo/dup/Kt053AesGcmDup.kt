package zoo.dup

import android.content.Context
import android.util.Log
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * kt053: a copy of kt001 (AES/GCM/NoPadding, 128-bit runtime key) in its own library module, so the debug build puts it
 * in a later DEX of the ART chain. Expected: the SAME asset as kt001 with one more occurrence (one asset, many occurrences).
 */
object Kt053AesGcmDup {
    @JvmStatic
    fun run(ctx: Context) {
        val rng = SecureRandom()
        val key = ByteArray(16).also { rng.nextBytes(it) }
        val iv = ByteArray(12).also { rng.nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        Log.d("zoo", "kt053 " + c.doFinal(byteArrayOf(53)).size)
    }
}
