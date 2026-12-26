package zoo.cases;

import android.content.Context;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv002: Cipher literal AES/CBC/PKCS5Padding, 192-bit runtime key -> AES-192-CBC (pkcs7). */
public final class Jv002AesCbcConst implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(Zoo.rnd(24), "AES"), new IvParameterSpec(Zoo.rnd(16)));
        Zoo.log("jv002", Zoo.hex(c.doFinal(new byte[] {2})));
    }
}
