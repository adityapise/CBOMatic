package zoo.cases;

import android.content.Context;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv030: IV and key come from the SAME array (WEAK-IV-EQUALS-KEY); AES/CBC/PKCS5Padding, 256-bit key -> AES-256-CBC (pkcs7). */
public final class Jv030IvEqualsKey implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        byte[] k = Zoo.rnd(32);
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(k, "AES"), new IvParameterSpec(k, 0, 16));
        Zoo.log("jv030", Zoo.hex(c.doFinal(new byte[] {30})));
    }
}
