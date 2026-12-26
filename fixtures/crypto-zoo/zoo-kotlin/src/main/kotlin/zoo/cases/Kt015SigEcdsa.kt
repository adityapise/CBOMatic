package zoo.cases

import android.content.Context
import java.security.Signature
import zoo.Case
import zoo.Zoo

/** kt015: Signature SHA256withECDSA -> ECDSA with SHA-256. */
class Kt015SigEcdsa : Case {
    override fun run(ctx: Context) {
        val s = Signature.getInstance("SHA256withECDSA")
        Zoo.log("kt015", s.algorithm + "@" + s.provider.name)
    }
}
