package zoo.cases

import android.content.Context
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import zoo.Case
import zoo.Zoo

/** kt013: KeyPairGenerator EC + ECGenParameterSpec("secp256r1") -> EC P-256. */
class Kt013EcKpgP256 : Case {
    override fun run(ctx: Context) {
        val g = KeyPairGenerator.getInstance("EC")
        g.initialize(ECGenParameterSpec("secp256r1"))
        Zoo.log("kt013", g.generateKeyPair().public.format)
    }
}
