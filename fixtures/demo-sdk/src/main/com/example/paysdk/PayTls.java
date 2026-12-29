package com.example.paysdk;

import java.security.cert.X509Certificate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/** Demo code for CBOMatic only: an old protocol and a trust manager that accepts everything, on purpose. */
public final class PayTls {
    public SSLContext context() throws Exception {
        SSLContext context = SSLContext.getInstance("TLSv1.1");
        context.init(null, new TrustManager[] {new AcceptAll()}, null);
        return context;
    }

    static final class AcceptAll implements X509TrustManager {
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
    }
}
