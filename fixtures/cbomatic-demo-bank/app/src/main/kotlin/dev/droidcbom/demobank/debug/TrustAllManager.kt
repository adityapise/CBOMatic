package dev.droidcbom.demobank.debug

import java.security.cert.X509Certificate
import javax.net.ssl.X509TrustManager

/** Trust-all TrustManager in a debug-named package that is still reachable from release code (§10 #2). */
class TrustAllManager : X509TrustManager {
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
    override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
}
