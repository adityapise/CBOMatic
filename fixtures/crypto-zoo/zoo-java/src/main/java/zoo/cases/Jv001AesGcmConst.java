package zoo.cases;

import android.content.Context;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv001: Cipher literal AES/GCM/NoPadding, 128-bit runtime key -> AES-128-GCM. */
public final class Jv001AesGcmConst implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(Zoo.rnd(16), "AES"), new GCMParameterSpec(128, Zoo.rnd(12)));
        Zoo.log("jv001", Zoo.hex(c.doFinal(new byte[] {1})));
    }
}
