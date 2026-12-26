package zoo.cases

import android.content.Context
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt056: Blowfish/CBC/PKCS5Padding (WEAK-BLOWFISH) and DESede with a 16-byte (2-key, 112-bit) key spec (WEAK-3DES-ENC). */
class Kt056BlowfishDesede2Key : Case {
    override fun run(ctx: Context) {
        val bf = Cipher.getInstance("Blowfish/CBC/PKCS5Padding")
        bf.init(Cipher.ENCRYPT_MODE, SecretKeySpec(Zoo.rnd(16), "Blowfish"), IvParameterSpec(Zoo.rnd(8)))
        Zoo.log("kt056", Zoo.hex(bf.doFinal(byteArrayOf(56))))
        val des = Cipher.getInstance("DESede/ECB/PKCS5Padding")
        des.init(Cipher.ENCRYPT_MODE, SecretKeySpec(Zoo.rnd(16), "DESede"))
        Zoo.log("kt056", Zoo.hex(des.doFinal(byteArrayOf(56))))
    }
}
