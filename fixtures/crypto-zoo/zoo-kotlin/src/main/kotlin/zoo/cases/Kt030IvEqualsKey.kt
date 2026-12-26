package zoo.cases

import android.content.Context
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt030: IV and key come from the SAME array (WEAK-IV-EQUALS-KEY); AES/CBC/PKCS5Padding, 256-bit key -> AES-256-CBC (pkcs7). */
class Kt030IvEqualsKey : Case {
    override fun run(ctx: Context) {
        val k = Zoo.rnd(32)
        val c = Cipher.getInstance("AES/CBC/PKCS5Padding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(k, "AES"), IvParameterSpec(k, 0, 16))
        Zoo.log("kt030", Zoo.hex(c.doFinal(byteArrayOf(30))))
    }
}
