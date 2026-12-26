package zoo.cases

import android.content.Context
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt011 (negative, row 2): static field written in clinit AND in a method -> Mac algorithm is runtime-determined. */
class Kt011StaticWrittenTwice : Case {
    override fun run(ctx: Context) {
        legacy(ctx.applicationInfo.targetSdkVersion < 0)
        val m = Mac.getInstance(macAlg)
        m.init(SecretKeySpec(Zoo.rnd(28), macAlg))
        Zoo.log("kt011", Zoo.hex(m.doFinal(byteArrayOf(11))))
    }

    companion object {
        @JvmField
        var macAlg = "HmacSHA224"

        @JvmStatic
        fun legacy(on: Boolean) {
            if (on) macAlg = "HmacMD5"
        }
    }
}
