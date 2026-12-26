package zoo.cases

import android.content.Context
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt029: GCMParameterSpec(96, constant IV) under AES/GCM, 192-bit key (WEAK-STATIC-IV HIGH; tag 96 = INFO only). */
class Kt029GcmConstIv : Case {
    override fun run(ctx: Context) {
        val iv = byteArrayOf(0x29, 0x29, 0x29, 0x29, 0x29, 0x29, 0x29, 0x29, 0x29, 0x29, 0x29, 0x29)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(Zoo.rnd(24), "AES"), GCMParameterSpec(96, iv))
        Zoo.log("kt029", Zoo.hex(c.doFinal(byteArrayOf(29))))
    }
}
