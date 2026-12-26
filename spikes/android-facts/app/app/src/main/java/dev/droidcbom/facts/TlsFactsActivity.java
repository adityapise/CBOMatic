package dev.droidcbom.facts;

import android.app.Activity;
import android.os.Build;
import android.os.Bundle;
import android.security.NetworkSecurityPolicy;
import android.text.TextUtils;
import android.util.Log;

import java.security.Provider;
import java.security.Security;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * M0-10 facts F13, F15 (and the cleartext policy seen by this app, F7 cross-check).
 * Every line goes to logcat tag M010 as "<fact> <key>=<value>".
 */
public class TlsFactsActivity extends Activity {
    private static final String TAG = "M010";
    private static final String[] NAMES = {"SSL", "SSLv3", "TLS", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3", "Default"};

    private static void log(String fact, String msg) {
        Log.i(TAG, fact + " " + msg);
    }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        log("ENV", "sdk=" + Build.VERSION.SDK_INT + " release=" + Build.VERSION.RELEASE + " fingerprint=" + Build.FINGERPRINT
            + " targetSdk=" + getApplicationInfo().targetSdkVersion);
        run("F7", this::f7);
        run("F15reg", TlsFactsActivity::registrations);
        for (String n : NAMES) {
            run("F15", () -> context(n));
        }
        run("F13", TlsFactsActivity::platformDefaults);
        log("END", "done");
        finish();
    }

    private interface Check { void run() throws Exception; }

    private static void run(String fact, Check c) {
        try {
            c.run();
        } catch (Throwable t) {
            log(fact, "error=" + t.getClass().getName() + ":" + t.getMessage());
        }
    }

    private static String join(String[] a) {
        return a == null ? "null" : TextUtils.join(",", a);
    }

    /** F7 cross-check: cleartext policy as seen by this app (targetSdk from the build). */
    private void f7() {
        NetworkSecurityPolicy p = NetworkSecurityPolicy.getInstance();
        log("F7", "cleartextPermitted=" + p.isCleartextTrafficPermitted()
            + (Build.VERSION.SDK_INT >= 24 ? " cleartextPermitted(example.com)=" + p.isCleartextTrafficPermitted("example.com") : ""));
    }

    /** F15: SSLContext registrations and aliases of every provider (Conscrypt first). */
    private static void registrations() {
        for (Provider p : Security.getProviders()) {
            List<String> algs = new ArrayList<>();
            for (Provider.Service s : p.getServices()) {
                if ("SSLContext".equals(s.getType())) {
                    algs.add(s.getAlgorithm() + "=" + s.getClassName());
                }
            }
            List<String> aliases = new ArrayList<>();
            for (Object k : p.keySet()) {
                String key = String.valueOf(k);
                if (key.startsWith("Alg.Alias.SSLContext.")) {
                    aliases.add(key.substring("Alg.Alias.SSLContext.".length()) + "->" + p.getProperty(key));
                }
            }
            if (algs.isEmpty() && aliases.isEmpty()) continue;
            Collections.sort(algs);
            Collections.sort(aliases);
            log("F15reg", "provider=" + p.getName() + " " + p.getVersion() + " class=" + p.getClass().getName()
                + " services=[" + TextUtils.join("; ", algs) + "] aliases=[" + TextUtils.join("; ", aliases) + "]");
        }
    }

    /** F15/F13: per name, what getInstance returns and which protocols are enabled by default. */
    private static void context(String name) throws Exception {
        SSLContext c;
        try {
            c = SSLContext.getInstance(name);
        } catch (Exception e) {
            log("F15", "name=" + name + " getInstance=fail:" + e.getClass().getSimpleName());
            return;
        }
        String head = "name=" + name + " provider=" + c.getProvider().getName() + " protocol=" + c.getProtocol();
        if (!"Default".equals(name)) {
            c.init(null, null, null);
        }
        log("F15", head + " defaultParams=" + join(c.getDefaultSSLParameters().getProtocols()));
        log("F15", head + " supportedParams=" + join(c.getSupportedSSLParameters().getProtocols()));
        SSLEngine e = c.createSSLEngine();
        log("F15", head + " engineEnabled=" + join(e.getEnabledProtocols()) + " engineSupported=" + join(e.getSupportedProtocols()));
        SSLSocket s = (SSLSocket) c.getSocketFactory().createSocket();
        log("F15", head + " socketEnabled=" + join(s.getEnabledProtocols()));
        s.close();
    }

    /** F13: what an app gets without choosing anything (HttpsURLConnection / default socket factory). */
    private static void platformDefaults() throws Exception {
        SSLSocket s = (SSLSocket) SSLSocketFactory.getDefault().createSocket();
        log("F13", "SSLSocketFactory.getDefault socketEnabled=" + join(s.getEnabledProtocols())
            + " supported=" + join(s.getSupportedProtocols()) + " class=" + s.getClass().getName());
        s.close();
        SSLSocket h = (SSLSocket) HttpsURLConnection.getDefaultSSLSocketFactory().createSocket();
        log("F13", "HttpsURLConnection.defaultFactory socketEnabled=" + join(h.getEnabledProtocols()));
        h.close();
        log("F13", "SSLContext.getDefault provider=" + SSLContext.getDefault().getProvider().getName()
            + " defaultParams=" + join(SSLContext.getDefault().getDefaultSSLParameters().getProtocols()));
        String[] suites = SSLContext.getDefault().getDefaultSSLParameters().getCipherSuites();
        int tls13 = 0;
        for (String x : suites) if (x.startsWith("TLS_AES_") || x.startsWith("TLS_CHACHA20_")) tls13++;
        log("F13", "defaultCipherSuites=" + suites.length + " tls13Suites=" + tls13);
    }
}
