package zoo.cases;

import android.content.Context;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv003: bare "AES" = AES/ECB/PKCS5Padding on Android (DEFAULTED_MODE), 128-bit runtime key -> AES-128-ECB. */
public final class Jv003AesBare implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        Cipher c = Cipher.getInstance("AES");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(Zoo.rnd(16), "AES"));
        Zoo.log("jv003", Zoo.hex(c.doFinal(new byte[] {3})));
    }
}
