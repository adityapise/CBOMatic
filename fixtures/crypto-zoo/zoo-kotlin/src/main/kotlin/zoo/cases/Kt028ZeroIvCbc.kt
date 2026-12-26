package zoo.cases

import android.content.Context
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt028: IvParameterSpec(ByteArray(16)) (all-zero IV) under AES/CBC/NoPadding, 256-bit key (WEAK-STATIC-IV, MEDIUM). */
class Kt028ZeroIvCbc : Case {
    override fun run(ctx: Context) {
        val c = Cipher.getInstance("AES/CBC/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(Zoo.rnd(32), "AES"), IvParameterSpec(ByteArray(16)))
        Zoo.log("kt028", Zoo.hex(c.doFinal(ByteArray(16))))
    }
}
