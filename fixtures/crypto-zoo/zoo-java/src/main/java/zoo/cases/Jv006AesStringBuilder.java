package zoo.cases;

import android.content.Context;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv006: explicit StringBuilder of constants -> AES/CFB/NoPadding -> AES-128-CFB. */
public final class Jv006AesStringBuilder implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        String t = new StringBuilder().append("AES").append('/').append("CFB").append("/NoPadding").toString();
        Cipher c = Cipher.getInstance(t);
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(Zoo.rnd(16), "AES"), new IvParameterSpec(Zoo.rnd(16)));
        Zoo.log("jv006", Zoo.hex(c.doFinal(new byte[] {6})));
    }
}
