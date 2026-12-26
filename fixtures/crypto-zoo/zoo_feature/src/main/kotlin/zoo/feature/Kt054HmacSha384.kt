package zoo.feature

import android.content.Context
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt054 (AAB dynamic-feature module only): Mac HmacSHA384 -> HMAC-SHA-384; shows every bundle module is scanned. */
class Kt054HmacSha384 : Case {
    override fun run(ctx: Context) {
        val m = Mac.getInstance("HmacSHA384")
        m.init(SecretKeySpec(Zoo.rnd(48), "HmacSHA384"))
        Zoo.log("kt054", Zoo.hex(m.doFinal(byteArrayOf(54))))
    }
}
