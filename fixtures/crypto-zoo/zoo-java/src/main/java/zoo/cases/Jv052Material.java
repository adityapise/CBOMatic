package zoo.cases;

import android.content.Context;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.spec.X509EncodedKeySpec;
import zoo.Case;
import zoo.Zoo;

/**
 * jv052: material files assets/certs/ca.pem (expired test CA, CERT-EXPIRED) and res/raw/pub.der (RSA 4096 SPKI),
 * read through CertificateFactory.generateCertificate and X509EncodedKeySpec + KeyFactory("RSA") (material sinks).
 */
public final class Jv052Material implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        Certificate ca;
        try (InputStream in = ctx.getAssets().open("certs/ca.pem")) {
            ca = CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
        int id = ctx.getResources().getIdentifier("pub", "raw", ctx.getPackageName());
        ByteArrayOutputStream der = new ByteArrayOutputStream();
        try (InputStream in = ctx.getResources().openRawResource(id)) {
            byte[] buf = new byte[1024];
            for (int n; (n = in.read(buf)) > 0; ) {
                der.write(buf, 0, n);
            }
        }
        PublicKey pub = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der.toByteArray()));
        Zoo.log("jv052", ca.getType() + " " + pub.getAlgorithm());
    }
}
