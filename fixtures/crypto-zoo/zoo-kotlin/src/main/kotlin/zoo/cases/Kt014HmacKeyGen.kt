package zoo.cases

import android.content.Context
import javax.crypto.KeyGenerator
import zoo.Case
import zoo.Zoo

/** kt014: KeyGenerator HmacSHA512 -> HMAC-SHA-512. */
class Kt014HmacKeyGen : Case {
    override fun run(ctx: Context) {
        Zoo.log("kt014", KeyGenerator.getInstance("HmacSHA512").generateKey().algorithm)
    }
}
