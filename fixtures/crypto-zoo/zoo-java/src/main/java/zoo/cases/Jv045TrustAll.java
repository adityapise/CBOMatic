package zoo.cases;

import android.content.Context;
import java.security.cert.X509Certificate;
import javax.net.ssl.X509TrustManager;
import zoo.Case;
import zoo.Zoo;

/** jv045: trust-all X509TrustManager with an empty checkServerTrusted (FIND-TRUST-ALL). */
public final class Jv045TrustAll implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        X509TrustManager tm = new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };
        tm.checkServerTrusted(new X509Certificate[0], "RSA");
        Zoo.log("jv045", tm.getAcceptedIssuers().length);
    }
}
