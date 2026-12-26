package dev.droidcbom.demobank

import dev.droidcbom.demobank.debug.TrustAllManager
import javax.net.ssl.SSLContext
import okhttp3.CertificatePinner
import okhttp3.OkHttpClient
import retrofit2.Retrofit

/**
 * Retrofit + OkHttp with a CertificatePinner on the public P-256 CA "Amazon Root CA 3" (SPKI SHA-256 below, from the
 * JDK cacerts copy of that root). One pin, no backup. The debug-named trust-all manager is reachable behind a
 * runtime preference.
 */
object ApiClient {
    private const val HOST = "api.demobank.example"
    private const val PIN_AMAZON_ROOT_CA_3 = "sha256/NqvDJlas/GRcYbcWE8S/IceH9cq77kg0jVhZeAPXq8k="

    fun create(insecure: Boolean): BankApi {
        val builder = OkHttpClient.Builder()
            .certificatePinner(CertificatePinner.Builder().add(HOST, PIN_AMAZON_ROOT_CA_3).build())
        if (insecure) {
            val tm = TrustAllManager()
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, arrayOf(tm), null)
            builder.sslSocketFactory(ctx.socketFactory, tm)
        }
        return Retrofit.Builder()
            .baseUrl("https://$HOST/")
            .client(builder.build())
            .build()
            .create(BankApi::class.java)
    }
}
