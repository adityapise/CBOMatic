package zoo.cases

import android.content.Context
import java.security.Signature
import zoo.Case
import zoo.Zoo

/** kt017: Signature SHA384withRSA/PSS -> RSASSA-PSS with SHA-384. */
class Kt017SigRsaPss : Case {
    override fun run(ctx: Context) {
        val s = Signature.getInstance("SHA384withRSA/PSS")
        Zoo.log("kt017", s.algorithm + "@" + s.provider.name)
    }
}
