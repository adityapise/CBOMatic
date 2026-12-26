package zoo.cases

import android.content.Context
import javax.crypto.KeyAgreement
import zoo.Case
import zoo.Zoo

/** kt044 (Miss, v0.2 row 3): algorithm from an instance field set in the constructor -> KeyAgreement ECDH. */
class Kt044MissInstanceField : Case {
    private val alg: String = "ECDH"

    override fun run(ctx: Context) {
        Zoo.log("kt044", KeyAgreement.getInstance(alg).algorithm)
    }
}
