package zoo.cases

import android.content.Context
import javax.crypto.Cipher
import zoo.Case
import zoo.Zoo

/** kt019: Cipher RSA/ECB/OAEPPadding -> OAEP with JCA default parameters (SHA-1, MGF1 SHA-1). */
class Kt019RsaOaep : Case {
    override fun run(ctx: Context) {
        val c = Cipher.getInstance("RSA/ECB/OAEPPadding")
        Zoo.log("kt019", c.algorithm + "@" + c.provider.name)
    }
}
