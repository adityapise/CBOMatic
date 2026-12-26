package zoo.cases

import android.content.Context
import java.security.Signature
import zoo.Case
import zoo.Zoo

/** kt016: Signature SHA1withRSA -> RSASSA-PKCS1 with SHA-1 (WEAK-SHA1-SIG). */
class Kt016SigSha1Rsa : Case {
    override fun run(ctx: Context) {
        val s = Signature.getInstance("SHA1withRSA")
        Zoo.log("kt016", s.algorithm + "@" + s.provider.name)
    }
}
