package zoo.cases

import android.content.Context
import android.os.Build
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt004: Cipher literal ChaCha20/Poly1305/NoPadding (API 28+) -> ChaCha20-Poly1305. */
class Kt004ChaChaPoly : Case {
    override fun run(ctx: Context) {
        if (Build.VERSION.SDK_INT < 28) {
            Zoo.log("kt004", "skipped")
            return
        }
        val c = Cipher.getInstance("ChaCha20/Poly1305/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(Zoo.rnd(32), "ChaCha20"), IvParameterSpec(Zoo.rnd(12)))
        Zoo.log("kt004", Zoo.hex(c.doFinal(byteArrayOf(4))))
    }
}
