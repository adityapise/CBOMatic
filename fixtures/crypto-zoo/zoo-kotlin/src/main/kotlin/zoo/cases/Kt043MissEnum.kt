package zoo.cases

import android.content.Context
import java.security.MessageDigest
import zoo.Case
import zoo.Zoo

/** kt043 (Miss, v0.2 enum tracking): algorithm from an enum constructor argument -> SHA-224. */
class Kt043MissEnum : Case {
    enum class Hash(val jca: String) { H224("SHA-224") }

    override fun run(ctx: Context) {
        Zoo.log("kt043", Zoo.hex(MessageDigest.getInstance(Hash.H224.jca).digest(byteArrayOf(43))))
    }
}
