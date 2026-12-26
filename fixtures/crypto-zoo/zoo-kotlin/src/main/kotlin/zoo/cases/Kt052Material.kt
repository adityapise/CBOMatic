package zoo.cases

import android.content.Context
import java.security.KeyFactory
import java.security.cert.CertificateFactory
import java.security.spec.X509EncodedKeySpec
import zoo.Case
import zoo.Zoo

/**
 * kt052: material files assets/certs/ca.pem (expired test CA, CERT-EXPIRED) and res/raw/pub.der (RSA 4096 SPKI),
 * read through CertificateFactory.generateCertificate and X509EncodedKeySpec + KeyFactory("RSA") (material sinks).
 */
class Kt052Material : Case {
    override fun run(ctx: Context) {
        val ca = ctx.assets.open("certs/ca.pem").use { CertificateFactory.getInstance("X.509").generateCertificate(it) }
        val id = ctx.resources.getIdentifier("pub", "raw", ctx.packageName)
        val der = ctx.resources.openRawResource(id).use { it.readBytes() }
        val pub = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(der))
        Zoo.log("kt052", ca.type + " " + pub.algorithm)
    }
}
