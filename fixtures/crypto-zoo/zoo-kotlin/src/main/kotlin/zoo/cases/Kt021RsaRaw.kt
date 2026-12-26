package zoo.cases

import android.content.Context
import javax.crypto.Cipher
import zoo.Case
import zoo.Zoo

/** kt021: Cipher RSA/ECB/NoPadding -> textbook RSA, padding raw (WEAK-RSA-RAW). */
class Kt021RsaRaw : Case {
    override fun run(ctx: Context) {
        val c = Cipher.getInstance("RSA/ECB/NoPadding")
        Zoo.log("kt021", c.algorithm + "@" + c.provider.name)
    }
}
