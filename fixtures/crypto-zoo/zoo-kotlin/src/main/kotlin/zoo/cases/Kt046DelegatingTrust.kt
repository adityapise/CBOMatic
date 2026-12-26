package zoo.cases

import android.content.Context
import java.security.KeyStore
import java.security.cert.X509Certificate
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import zoo.Case
import zoo.Zoo

/** kt046 (known false positive): trust manager that delegates to the TrustManagerFactory one -> must NOT fire FIND-TRUST-ALL. */
class Kt046DelegatingTrust : Case {
    class Delegating(private val inner: X509TrustManager) : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = inner.checkClientTrusted(chain, authType)
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = inner.checkServerTrusted(chain, authType)
        override fun getAcceptedIssuers(): Array<X509Certificate> = inner.acceptedIssuers
    }

    override fun run(ctx: Context) {
        val f = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        f.init(null as KeyStore?)
        f.trustManagers.filterIsInstance<X509TrustManager>().forEach { Zoo.log("kt046", Delegating(it).acceptedIssuers.size) }
    }
}
