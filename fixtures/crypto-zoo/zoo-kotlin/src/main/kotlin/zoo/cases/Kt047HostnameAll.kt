package zoo.cases

import android.content.Context
import javax.net.ssl.HostnameVerifier
import zoo.Case
import zoo.Zoo

/** kt047: HostnameVerifier Kotlin lambda (SAM) that returns constant true (FIND-HOSTNAME-ALL). */
class Kt047HostnameAll : Case {
    override fun run(ctx: Context) {
        val v = HostnameVerifier { _, _ -> true }
        Zoo.log("kt047", v.verify("zoo.example", null))
    }
}
