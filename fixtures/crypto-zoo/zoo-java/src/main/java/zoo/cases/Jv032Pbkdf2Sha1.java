package zoo.cases;

import android.content.Context;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv032: PBEKeySpec(pw, salt, 1000, 256) + SecretKeyFactory PBKDF2WithHmacSHA1 (WEAK-PBKDF-ITER, LEGACY-SHA1-KDF). */
public final class Jv032Pbkdf2Sha1 implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        char[] pw = ctx.getPackageName().toCharArray();
        PBEKeySpec spec = new PBEKeySpec(pw, Zoo.rnd(16), 1000, 256);
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1");
        Zoo.log("jv032", f.generateSecret(spec).getEncoded().length);
    }
}
