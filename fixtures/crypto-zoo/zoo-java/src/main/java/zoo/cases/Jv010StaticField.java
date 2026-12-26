package zoo.cases;

import android.content.Context;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv010: non-final static field with one constant assignment in clinit (Java form of a companion val) -> AES-128-CBC (pkcs7). */
public final class Jv010StaticField implements Case {
    static String transformation = "AES/CBC/PKCS5Padding";

    @Override
    public void run(Context ctx) throws Exception {
        Cipher c = Cipher.getInstance(transformation);
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(Zoo.rnd(16), "AES"), new IvParameterSpec(Zoo.rnd(16)));
        Zoo.log("jv010", Zoo.hex(c.doFinal(new byte[] {10})));
    }
}
