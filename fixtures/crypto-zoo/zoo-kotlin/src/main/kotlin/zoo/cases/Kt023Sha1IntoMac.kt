package zoo.cases

import android.content.Context
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt023: SHA-1 output flows into a Mac (purpose integrity); the Mac is HMAC-SHA-256. */
class Kt023Sha1IntoMac : Case {
    override fun run(ctx: Context) {
        val h = MessageDigest.getInstance("SHA-1").digest(Zoo.rnd(8))
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(Zoo.rnd(32), "HmacSHA256"))
        mac.update(h)
        Zoo.log("kt023", Zoo.hex(mac.doFinal()))
    }
}
