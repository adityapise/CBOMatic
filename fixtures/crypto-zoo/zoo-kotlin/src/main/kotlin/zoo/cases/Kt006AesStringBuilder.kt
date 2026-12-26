package zoo.cases

import android.content.Context
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt006: explicit StringBuilder of constants -> AES/CFB/NoPadding -> AES-128-CFB. */
class Kt006AesStringBuilder : Case {
    override fun run(ctx: Context) {
        val t = StringBuilder().append("AES").append('/').append("CFB").append("/NoPadding").toString()
        val c = Cipher.getInstance(t)
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(Zoo.rnd(16), "AES"), IvParameterSpec(Zoo.rnd(16)))
        Zoo.log("kt006", Zoo.hex(c.doFinal(byteArrayOf(6))))
    }
}
