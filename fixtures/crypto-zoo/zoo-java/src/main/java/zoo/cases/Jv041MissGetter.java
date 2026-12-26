package zoo.cases;

import android.content.Context;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv041 (Miss, v0.2 getter tracking): algorithm from a getter -> DESede/CBC/PKCS5Padding, 168-bit key. */
public final class Jv041MissGetter implements Case {
    private String transformation() {
        return "DESede/CBC/PKCS5Padding";
    }

    @Override
    public void run(Context ctx) throws Exception {
        Cipher c = Cipher.getInstance(transformation());
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(Zoo.rnd(24), "DESede"), new IvParameterSpec(Zoo.rnd(8)));
        Zoo.log("jv041", Zoo.hex(c.doFinal(new byte[] {41})));
    }
}
