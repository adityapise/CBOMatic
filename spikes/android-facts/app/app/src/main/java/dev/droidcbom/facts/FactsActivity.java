package dev.droidcbom.facts;

import android.app.Activity;
import android.os.Build;
import android.os.Bundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.util.Log;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/** M0-09 facts F2, F3, F4. Every line goes to logcat tag M009 as "M009 <fact> <key>=<value>". */
public class FactsActivity extends Activity {
    private static final String TAG = "M009";

    private static void log(String fact, String msg) {
        Log.i(TAG, fact + " " + msg);
    }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        log("ENV", "sdk=" + Build.VERSION.SDK_INT + " release=" + Build.VERSION.RELEASE + " fingerprint=" + Build.FINGERPRINT);
        run("F2", this::f2);
        run("F3", this::f3);
        run("F4", this::f4);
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

    private static KeyPair rsa() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        return g.generateKeyPair();
    }

    /** F2: MGF1 digest of OAEPWithSHA-256AndMGF1Padding without an OAEPParameterSpec. */
    private void f2() throws Exception {
        KeyPair kp = rsa();
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        c.init(Cipher.ENCRYPT_MODE, kp.getPublic());
        log("F2", "provider=" + c.getProvider().getName() + " " + c.getProvider().getVersion());
        AlgorithmParameters p = c.getParameters();
        if (p != null) {
            OAEPParameterSpec s = p.getParameterSpec(OAEPParameterSpec.class);
            log("F2", "params digest=" + s.getDigestAlgorithm() + " mgf=" + s.getMGFAlgorithm()
                + " mgfDigest=" + ((MGF1ParameterSpec) s.getMGFParameters()).getDigestAlgorithm());
        } else {
            log("F2", "params=null");
        }
        byte[] ct = c.doFinal("m009".getBytes("UTF-8"));
        for (String mgf : new String[] {"SHA-1", "SHA-256"}) {
            Cipher d = Cipher.getInstance("RSA/ECB/OAEPPadding");
            d.init(Cipher.DECRYPT_MODE, kp.getPrivate(),
                new OAEPParameterSpec("SHA-256", "MGF1", new MGF1ParameterSpec(mgf), PSource.PSpecified.DEFAULT));
            String r;
            try {
                r = "ok:" + new String(d.doFinal(ct), "UTF-8");
            } catch (Exception e) {
                r = "fail:" + e.getClass().getSimpleName();
            }
            log("F2", "decrypt oaepDigest=SHA-256 mgf1=" + mgf + " -> " + r);
        }
    }

    /** F3: padding of a bare Cipher.getInstance("RSA"). */
    private void f3() throws Exception {
        KeyPair kp = rsa();
        Cipher c = Cipher.getInstance("RSA");
        c.init(Cipher.ENCRYPT_MODE, kp.getPublic());
        log("F3", "provider=" + c.getProvider().getName() + " algorithm=" + c.getAlgorithm());
        byte[] m = {0x42};
        byte[] a = c.doFinal(m);
        c.init(Cipher.ENCRYPT_MODE, kp.getPublic());
        byte[] a2 = c.doFinal(m);
        log("F3", "deterministic=" + Arrays.equals(a, a2) + " ctLen=" + a.length);
        Cipher raw = Cipher.getInstance("RSA/ECB/NoPadding");
        raw.init(Cipher.DECRYPT_MODE, kp.getPrivate());
        byte[] em = raw.doFinal(a);
        BigInteger v = new BigInteger(1, em);
        log("F3", "rawDecryptValue=" + v.toString(16) + " (0x42 = NoPadding; 0002... = PKCS1 v1.5)");
        log("F3", "rawDecryptPrefix=" + String.format("%02x%02x", em[0], em.length > 1 ? em[1] : 0) + " emLen=" + em.length);
        for (String t : new String[] {"RSA/ECB/PKCS1Padding", "RSA/ECB/NoPadding"}) {
            Cipher d = Cipher.getInstance(t);
            d.init(Cipher.DECRYPT_MODE, kp.getPrivate());
            String r;
            try {
                byte[] out = d.doFinal(a);
                r = "ok len=" + out.length + " last=" + String.format("%02x", out[out.length - 1]);
            } catch (Exception e) {
                r = "fail:" + e.getClass().getSimpleName();
            }
            log("F3", "decrypt " + t + " -> " + r);
        }
    }

    /** F4: Android Keystore key sizes when setKeySize is not called. */
    private void f4() throws Exception {
        String ks = "AndroidKeyStore";
        KeyPairGenerator rsa = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, ks);
        rsa.initialize(new KeyGenParameterSpec.Builder("m009-rsa", KeyProperties.PURPOSE_SIGN)
            .setDigests(KeyProperties.DIGEST_SHA256).setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1).build());
        KeyPair r = rsa.generateKeyPair();
        RSAPublicKey rp = (RSAPublicKey) r.getPublic();
        log("F4", "RSA bits=" + rp.getModulus().bitLength() + " e=" + rp.getPublicExponent());
        KeyPairGenerator ec = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ks);
        ec.initialize(new KeyGenParameterSpec.Builder("m009-ec", KeyProperties.PURPOSE_SIGN).setDigests(KeyProperties.DIGEST_SHA256).build());
        ECPublicKey ep = (ECPublicKey) ec.generateKeyPair().getPublic();
        log("F4", "EC fieldBits=" + ep.getParams().getCurve().getField().getFieldSize() + " orderBits=" + ep.getParams().getOrder().bitLength());
        secret("AES", KeyProperties.KEY_ALGORITHM_AES,
            new KeyGenParameterSpec.Builder("m009-aes", KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
        for (String h : new String[] {"HmacSHA1", "HmacSHA224", "HmacSHA256", "HmacSHA384", "HmacSHA512"}) {
            secret(h, h, new KeyGenParameterSpec.Builder("m009-" + h, KeyProperties.PURPOSE_SIGN).build());
        }
    }

    private static void secret(String label, String alg, KeyGenParameterSpec spec) throws Exception {
        String ks = "AndroidKeyStore";
        try {
            KeyGenerator g = KeyGenerator.getInstance(alg, ks);
            g.init(spec);
            SecretKey k = g.generateKey();
            KeyInfo info = (KeyInfo) SecretKeyFactory.getInstance(k.getAlgorithm(), ks).getKeySpec(k, KeyInfo.class);
            log("F4", label + " bits=" + info.getKeySize() + " insideSecureHardware=" + info.isInsideSecureHardware());
        } catch (Exception e) {
            log("F4", label + " error=" + e.getClass().getName() + ":" + e.getMessage());
        }
    }
}
