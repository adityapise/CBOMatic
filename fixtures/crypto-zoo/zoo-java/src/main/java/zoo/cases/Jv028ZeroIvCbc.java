package zoo.cases;

import android.content.Context;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv028: IvParameterSpec(new byte[16]) (all-zero IV) under AES/CBC/NoPadding, 256-bit key (WEAK-STATIC-IV, MEDIUM). */
public final class Jv028ZeroIvCbc implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        Cipher c = Cipher.getInstance("AES/CBC/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(Zoo.rnd(32), "AES"), new IvParameterSpec(new byte[16]));
        Zoo.log("jv028", Zoo.hex(c.doFinal(new byte[16])));
    }
}
