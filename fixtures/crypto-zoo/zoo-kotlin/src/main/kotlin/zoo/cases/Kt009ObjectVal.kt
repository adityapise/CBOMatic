package zoo.cases

import android.content.Context
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt009: Kotlin object with a non-const val (static field set once in clinit) -> AES/CTR, 256-bit key -> AES-256-CTR. */
object Kt009ObjectVal : Case {
    private val transformation = "AES/CTR/NoPadding"

    override fun run(ctx: Context) {
        val c = Cipher.getInstance(transformation)
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(Zoo.rnd(32), "AES"), IvParameterSpec(Zoo.rnd(16)))
        Zoo.log("kt009", Zoo.hex(c.doFinal(byteArrayOf(9))))
    }
}
