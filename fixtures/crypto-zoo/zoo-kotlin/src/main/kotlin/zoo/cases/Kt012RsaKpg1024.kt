package zoo.cases

import android.content.Context
import java.security.KeyPairGenerator
import zoo.Case
import zoo.Zoo

/** kt012: KeyPairGenerator RSA + initialize(1024) -> RSA-1024 (WEAK-RSA-LT2048). */
class Kt012RsaKpg1024 : Case {
    override fun run(ctx: Context) {
        val g = KeyPairGenerator.getInstance("RSA")
        g.initialize(1024)
        Zoo.log("kt012", g.generateKeyPair().public.format)
    }
}
