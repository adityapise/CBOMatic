package zoo.cases

import android.content.Context
import javax.crypto.Cipher
import zoo.Case
import zoo.Zoo

/** kt018: Cipher RSA/ECB/OAEPWithSHA-256AndMGF1Padding -> OAEP SHA-256, no OAEPParameterSpec (MGF1 digest: M0 F2). */
class Kt018RsaOaepSha256 : Case {
    override fun run(ctx: Context) {
        val c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
        Zoo.log("kt018", c.algorithm + "@" + c.provider.name)
    }
}
