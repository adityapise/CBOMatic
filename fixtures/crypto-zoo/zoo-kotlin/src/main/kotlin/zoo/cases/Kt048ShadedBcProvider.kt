package zoo.cases

import android.content.Context
import java.security.Security
import zoo.Case
import zoo.Zoo
import zoo.shade.bc.jce.provider.BouncyCastleProvider

/** kt048: Security.insertProviderAt(shaded BouncyCastleProvider stub, 1) -> provider-subclass detection under zoo.shade.bc. */
class Kt048ShadedBcProvider : Case {
    override fun run(ctx: Context) {
        Zoo.log("kt048", Security.insertProviderAt(BouncyCastleProvider(), 1))
        Security.removeProvider("BC")
    }
}
