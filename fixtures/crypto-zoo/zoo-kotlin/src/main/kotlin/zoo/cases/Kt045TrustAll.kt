package zoo.cases

import android.content.Context
import java.security.cert.X509Certificate
import javax.net.ssl.X509TrustManager
import zoo.Case
import zoo.Zoo

/** kt045: trust-all X509TrustManager with an empty checkServerTrusted (FIND-TRUST-ALL). */
class Kt045TrustAll : Case {
    override fun run(ctx: Context) {
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        }
        tm.checkServerTrusted(arrayOf(), "RSA")
        Zoo.log("kt045", tm.acceptedIssuers.size)
    }
}
