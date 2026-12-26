package zoo.cases;

import android.content.Context;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import zoo.Case;
import zoo.Zoo;

/** jv046 (known false positive): trust manager that delegates to the TrustManagerFactory one -> must NOT fire FIND-TRUST-ALL. */
public final class Jv046DelegatingTrust implements Case {
    static final class Delegating implements X509TrustManager {
        private final X509TrustManager inner;

        Delegating(X509TrustManager inner) {
            this.inner = inner;
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            inner.checkClientTrusted(chain, authType);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            inner.checkServerTrusted(chain, authType);
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return inner.getAcceptedIssuers();
        }
    }

    @Override
    public void run(Context ctx) throws Exception {
        TrustManagerFactory f = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        f.init((KeyStore) null);
        for (TrustManager t : f.getTrustManagers()) {
            if (t instanceof X509TrustManager) {
                Zoo.log("jv046", new Delegating((X509TrustManager) t).getAcceptedIssuers().length);
            }
        }
    }
}
