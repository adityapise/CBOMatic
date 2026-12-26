package e1;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Small input app for the M0-01 spike: crypto calls, lambdas, switches, try/catch, arrays. */
public final class App {
    interface Op { byte[] apply(byte[] in) throws Exception; }

    static byte[] sha(byte[] in) throws Exception { return MessageDigest.getInstance("SHA-256").digest(in); }

    static byte[] gcm(byte[] in) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "AES"), new GCMParameterSpec(128, new byte[12]));
        return c.doFinal(in);
    }

    static String kind(int n) {
        switch (n) {
            case 1: return "one";
            case 7: return "seven";
            case 1000: return "big";
            default: return n < 0 ? "neg" : "other";
        }
    }

    static String sw(String s) {
        switch (s) { case "MD5": return "weak"; case "SHA-256": return "ok"; default: return "?"; }
    }

    public static void main(String[] args) throws Exception {
        List<Op> ops = new ArrayList<>();
        ops.add(App::sha);
        ops.add(App::gcm);
        ops.add(in -> in.clone());
        Function<String, Integer> len = String::length;
        long[] acc = new long[4];
        for (Op op : ops) {
            try {
                byte[] out = op.apply("hello".getBytes("UTF-8"));
                acc[out.length % 4] += out.length;
            } catch (Exception e) {
                acc[0]--;
            }
        }
        System.out.println(kind(args.length) + sw(args.length > 0 ? args[0] : "MD5") + len.apply("x") + acc[0]);
    }
}
