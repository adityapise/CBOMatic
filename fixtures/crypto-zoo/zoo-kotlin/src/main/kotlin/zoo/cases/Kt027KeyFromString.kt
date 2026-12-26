package zoo.cases

import android.content.Context
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt027: HMAC key from toByteArray() of the literal "1234567890123456" (low-entropy; the §10 #6 leak canary). */
class Kt027KeyFromString : Case {
    override fun run(ctx: Context) {
        Zoo.log("kt027", SecretKeySpec("1234567890123456".toByteArray(Charsets.UTF_8), "HmacSHA256").algorithm)
    }
}
