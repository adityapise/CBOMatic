package zoo.cases

import android.content.Context
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt001: Cipher literal AES/GCM/NoPadding, 128-bit runtime key -> AES-128-GCM. */
class Kt001AesGcmConst : Case {
    override fun run(ctx: Context) {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(Zoo.rnd(16), "AES"), GCMParameterSpec(128, Zoo.rnd(12)))
        Zoo.log("kt001", Zoo.hex(c.doFinal(byteArrayOf(1))))
    }
}
