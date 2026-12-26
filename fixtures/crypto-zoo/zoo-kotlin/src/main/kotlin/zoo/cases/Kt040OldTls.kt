package zoo.cases

import android.content.Context
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import zoo.Case
import zoo.Zoo

/** kt040: SSLContext.getInstance("TLSv1.1") + setEnabledProtocols(["TLSv1","TLSv1.2"]) (WEAK-TLS-LT12). Never connects. */
class Kt040OldTls : Case {
    override fun run(ctx: Context) {
        val sc = SSLContext.getInstance("TLSv1.1")
        sc.init(null, null, null)
        val s = sc.socketFactory.createSocket() as SSLSocket
        s.enabledProtocols = arrayOf("TLSv1", "TLSv1.2")
        Zoo.log("kt040", s.enabledProtocols.joinToString(","))
        s.close()
    }
}
