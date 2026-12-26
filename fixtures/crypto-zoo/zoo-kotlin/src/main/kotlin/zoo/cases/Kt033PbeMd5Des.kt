package zoo.cases

import android.content.Context
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import zoo.Case
import zoo.Zoo

/** kt033: SecretKeyFactory PBEWithMD5AndDES (WEAK-DES). */
class Kt033PbeMd5Des : Case {
    override fun run(ctx: Context) {
        val f = SecretKeyFactory.getInstance("PBEWithMD5AndDES")
        Zoo.log("kt033", f.generateSecret(PBEKeySpec(ctx.packageName.toCharArray())).algorithm)
    }
}
