package zoo.cases;

import android.content.Context;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv008: static final constant in another class (javac inlines it) -> AES/CTR/NoPadding, 192-bit key -> AES-192-CTR. */
public final class Jv008StaticFinalOther implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        Cipher c = Cipher.getInstance(Jv008Algs.TRANSFORMATION);
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(Zoo.rnd(24), "AES"), new IvParameterSpec(Zoo.rnd(16)));
        Zoo.log("jv008", Zoo.hex(c.doFinal(new byte[] {8})));
    }
}

final class Jv008Algs {
    static final String TRANSFORMATION = "AES/CTR/NoPadding";

    private Jv008Algs() {
    }
}
