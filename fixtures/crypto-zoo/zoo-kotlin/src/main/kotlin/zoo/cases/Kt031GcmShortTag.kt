package zoo.cases

import android.content.Context
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt031: GCMParameterSpec(64, runtime IV) under AES/GCM, 256-bit key (WEAK-GCM-TAG). */
class Kt031GcmShortTag : Case {
    override fun run(ctx: Context) {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(Zoo.rnd(32), "AES"), GCMParameterSpec(64, Zoo.rnd(12)))
        Zoo.log("kt031", Zoo.hex(c.doFinal(byteArrayOf(31))))
    }
}
