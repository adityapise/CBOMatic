package zoo.cases;

import android.content.Context;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv005: string concatenation of constants ("AES/" + mode + "/NoPadding"; D8 lowers it to StringBuilder, M0 F5) -> AES-128-CTR. */
public final class Jv005AesConcat implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        String mode = "CTR"; // not final: javac must not fold the concatenation
        Cipher c = Cipher.getInstance("AES/" + mode + "/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(Zoo.rnd(16), "AES"), new IvParameterSpec(Zoo.rnd(16)));
        Zoo.log("jv005", Zoo.hex(c.doFinal(new byte[] {5})));
    }
}
