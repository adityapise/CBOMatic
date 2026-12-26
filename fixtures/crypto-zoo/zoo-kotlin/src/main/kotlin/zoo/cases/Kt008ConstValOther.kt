package zoo.cases

import android.content.Context
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt008: const val in another object (kotlinc inlines it, like javac static final) -> AES/CTR, 192-bit key -> AES-192-CTR. */
class Kt008ConstValOther : Case {
    override fun run(ctx: Context) {
        val c = Cipher.getInstance(Kt008Algs.TRANSFORMATION)
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(Zoo.rnd(24), "AES"), IvParameterSpec(Zoo.rnd(16)))
        Zoo.log("kt008", Zoo.hex(c.doFinal(byteArrayOf(8))))
    }
}

object Kt008Algs {
    const val TRANSFORMATION = "AES/CTR/NoPadding"
}
