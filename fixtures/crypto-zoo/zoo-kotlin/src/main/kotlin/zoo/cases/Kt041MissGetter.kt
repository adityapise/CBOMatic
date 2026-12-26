package zoo.cases

import android.content.Context
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt041 (Miss, v0.2 getter tracking): algorithm from a property getter -> DESede/CBC/PKCS5Padding, 168-bit key. */
class Kt041MissGetter : Case {
    val transformation: String
        get() = "DESede/CBC/PKCS5Padding"

    override fun run(ctx: Context) {
        val c = Cipher.getInstance(transformation)
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(Zoo.rnd(24), "DESede"), IvParameterSpec(Zoo.rnd(8)))
        Zoo.log("kt041", Zoo.hex(c.doFinal(byteArrayOf(41))))
    }
}
