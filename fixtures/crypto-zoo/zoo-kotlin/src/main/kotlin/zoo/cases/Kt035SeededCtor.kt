package zoo.cases

import android.content.Context
import java.security.SecureRandom
import zoo.Case
import zoo.Zoo

/** kt035: SecureRandom(constant seed) (constant seed; supplemental on Android 7+). */
class Kt035SeededCtor : Case {
    override fun run(ctx: Context) {
        val r = SecureRandom("zoo-seed-035".toByteArray(Charsets.UTF_8))
        Zoo.log("kt035", r.nextInt())
    }
}
