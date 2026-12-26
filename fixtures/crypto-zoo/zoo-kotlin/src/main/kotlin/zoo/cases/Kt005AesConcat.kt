package zoo.cases

import android.content.Context
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt005: string concatenation of constants ("AES/" + mode + "/NoPadding"; StringBuilder in DEX, M0 F5) -> AES-128-CTR. */
class Kt005AesConcat : Case {
    override fun run(ctx: Context) {
        var mode = "CTR" // var: kotlinc must not fold the concatenation
        mode = mode.trim()
        val c = Cipher.getInstance("AES/" + mode + "/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(Zoo.rnd(16), "AES"), IvParameterSpec(Zoo.rnd(16)))
        Zoo.log("kt005", Zoo.hex(c.doFinal(byteArrayOf(5))))
    }
}
