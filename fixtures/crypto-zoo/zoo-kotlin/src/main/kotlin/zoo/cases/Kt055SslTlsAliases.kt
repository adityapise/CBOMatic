package zoo.cases

import android.content.Context
import javax.net.ssl.SSLContext
import zoo.Case
import zoo.Zoo

/** kt055 (known false positive): SSLContext.getInstance("SSL") and ("TLS") -> no WEAK-TLS-LT12 (Conscrypt aliases). */
class Kt055SslTlsAliases : Case {
    override fun run(ctx: Context) {
        val a = SSLContext.getInstance("SSL")
        val b = SSLContext.getInstance("TLS")
        Zoo.log("kt055", a.protocol + " " + b.protocol)
    }
}
