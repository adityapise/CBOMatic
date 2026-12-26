package zoo.cases

import android.content.Context
import java.security.KeyPairGenerator
import javax.crypto.Cipher
import zoo.Case
import zoo.Zoo

/** kt020: Cipher RSA/ECB/PKCS1Padding + init(ENCRYPT_MODE) (WEAK-RSA-PKCS1V15-ENC); key from KeyPairGenerator RSA 3072. */
class Kt020RsaPkcs1Encrypt : Case {
    override fun run(ctx: Context) {
        val g = KeyPairGenerator.getInstance("RSA")
        g.initialize(3072)
        val kp = g.generateKeyPair()
        val c = Cipher.getInstance("RSA/ECB/PKCS1Padding")
        c.init(Cipher.ENCRYPT_MODE, kp.public)
        Zoo.log("kt020", c.doFinal(byteArrayOf(20)).size)
    }
}
