package zoo.cases

import android.content.Context
import java.security.SecureRandom
import zoo.Case
import zoo.Zoo

/** kt034: SecureRandom.getInstance("SHA1PRNG") + setSeed(constant); minSdk 24 -> RNG-SEED-SUPPLEMENTAL. */
class Kt034Sha1PrngSeed : Case {
    override fun run(ctx: Context) {
        val r = SecureRandom.getInstance("SHA1PRNG")
        r.setSeed(0x5eed0034L)
        Zoo.log("kt034", r.nextInt())
    }
}
