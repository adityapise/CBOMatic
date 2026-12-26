package zoo.cases

import android.content.Context
import java.security.Signature
import zoo.Case
import zoo.Zoo

/** kt042 (Miss, v0.2 caller-argument propagation): algorithm passed through a wrapper parameter -> SHA512withECDSA. */
class Kt042MissWrapperParam : Case {
    override fun run(ctx: Context) {
        Zoo.log("kt042", signer("SHA512withECDSA").algorithm)
    }

    companion object {
        @JvmStatic
        fun signer(alg: String): Signature = Signature.getInstance(alg)
    }
}
