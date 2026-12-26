package zoo.cases;

import android.content.Context;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv031: GCMParameterSpec(64, runtime IV) under AES/GCM, 256-bit key (WEAK-GCM-TAG). */
public final class Jv031GcmShortTag implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(Zoo.rnd(32), "AES"), new GCMParameterSpec(64, Zoo.rnd(12)));
        Zoo.log("jv031", Zoo.hex(c.doFinal(new byte[] {31})));
    }
}
