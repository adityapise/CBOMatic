package zoo.cases

import android.content.Context
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt003: bare "AES" = AES/ECB/PKCS5Padding on Android (DEFAULTED_MODE), 128-bit runtime key -> AES-128-ECB. */
class Kt003AesBare : Case {
    override fun run(ctx: Context) {
        val c = Cipher.getInstance("AES")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(Zoo.rnd(16), "AES"))
        Zoo.log("kt003", Zoo.hex(c.doFinal(byteArrayOf(3))))
    }
}
