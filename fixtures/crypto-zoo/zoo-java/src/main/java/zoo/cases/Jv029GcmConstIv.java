package zoo.cases;

import android.content.Context;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv029: GCMParameterSpec(96, constant IV) under AES/GCM, 192-bit key (WEAK-STATIC-IV HIGH; tag 96 = INFO only). */
public final class Jv029GcmConstIv implements Case {
    private static final byte[] IV = {0x29, 0x29, 0x29, 0x29, 0x29, 0x29, 0x29, 0x29, 0x29, 0x29, 0x29, 0x29};

    @Override
    public void run(Context ctx) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(Zoo.rnd(24), "AES"), new GCMParameterSpec(96, IV));
        Zoo.log("jv029", Zoo.hex(c.doFinal(new byte[] {29})));
    }
}
