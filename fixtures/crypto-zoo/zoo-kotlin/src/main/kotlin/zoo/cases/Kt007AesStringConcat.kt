package zoo.cases

import android.content.Context
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt007: String.concat of constants -> AES/OFB/NoPadding -> AES-128-OFB. */
class Kt007AesStringConcat : Case {
    override fun run(ctx: Context) {
        @Suppress("PLATFORM_CLASS_MAPPED_TO_KOTLIN")
        val t = ("AES/" as java.lang.String).concat("OFB/NoPadding")
        val c = Cipher.getInstance(t)
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(Zoo.rnd(16), "AES"), IvParameterSpec(Zoo.rnd(16)))
        Zoo.log("kt007", Zoo.hex(c.doFinal(byteArrayOf(7))))
    }
}
