package zoo.cases

import android.content.Context
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt010: companion object val (static field of the outer class, set once in clinit) -> AES-128-CBC (pkcs7). */
class Kt010CompanionVal : Case {
    override fun run(ctx: Context) {
        val c = Cipher.getInstance(TRANSFORMATION)
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(Zoo.rnd(16), "AES"), IvParameterSpec(Zoo.rnd(16)))
        Zoo.log("kt010", Zoo.hex(c.doFinal(byteArrayOf(10))))
    }

    companion object {
        private val TRANSFORMATION = "AES/CBC/PKCS5Padding"
    }
}
