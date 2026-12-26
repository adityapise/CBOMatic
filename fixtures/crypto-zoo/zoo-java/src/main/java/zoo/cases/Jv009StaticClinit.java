package zoo.cases;

import android.content.Context;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv009: blank static final assigned once in clinit (not a compile-time constant) -> AES/CTR, 256-bit key -> AES-256-CTR. */
public final class Jv009StaticClinit implements Case {
    static final String TRANSFORMATION;

    static {
        TRANSFORMATION = "AES/CTR/NoPadding";
    }

    @Override
    public void run(Context ctx) throws Exception {
        Cipher c = Cipher.getInstance(TRANSFORMATION);
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(Zoo.rnd(32), "AES"), new IvParameterSpec(Zoo.rnd(16)));
        Zoo.log("jv009", Zoo.hex(c.doFinal(new byte[] {9})));
    }
}
