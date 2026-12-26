package zoo.cases

import android.content.Context
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import zoo.Case
import zoo.Zoo

/** kt032: PBEKeySpec(pw, salt, 1000, 256) + SecretKeyFactory PBKDF2WithHmacSHA1 (WEAK-PBKDF-ITER, LEGACY-SHA1-KDF). */
class Kt032Pbkdf2Sha1 : Case {
    override fun run(ctx: Context) {
        val spec = PBEKeySpec(ctx.packageName.toCharArray(), Zoo.rnd(16), 1000, 256)
        val f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1")
        Zoo.log("kt032", f.generateSecret(spec).encoded.size)
    }
}
