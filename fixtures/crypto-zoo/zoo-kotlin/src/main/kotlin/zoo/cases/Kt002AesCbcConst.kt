package zoo.cases

import android.content.Context
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt002: Cipher literal AES/CBC/PKCS5Padding, 192-bit runtime key -> AES-192-CBC (pkcs7). */
class Kt002AesCbcConst : Case {
    override fun run(ctx: Context) {
        val c = Cipher.getInstance("AES/CBC/PKCS5Padding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(Zoo.rnd(24), "AES"), IvParameterSpec(Zoo.rnd(16)))
        Zoo.log("kt002", Zoo.hex(c.doFinal(byteArrayOf(2))))
    }
}
