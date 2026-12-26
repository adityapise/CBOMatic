package zoo.cases;

import android.content.Context;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv007: String.concat of constants -> AES/OFB/NoPadding -> AES-128-OFB. */
public final class Jv007AesStringConcat implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        Cipher c = Cipher.getInstance("AES/".concat("OFB/NoPadding"));
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(Zoo.rnd(16), "AES"), new IvParameterSpec(Zoo.rnd(16)));
        Zoo.log("jv007", Zoo.hex(c.doFinal(new byte[] {7})));
    }
}
