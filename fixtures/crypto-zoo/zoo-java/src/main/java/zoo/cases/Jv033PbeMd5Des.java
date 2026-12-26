package zoo.cases;

import android.content.Context;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv033: SecretKeyFactory PBEWithMD5AndDES (WEAK-DES). */
public final class Jv033PbeMd5Des implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBEWithMD5AndDES");
        Zoo.log("jv033", f.generateSecret(new PBEKeySpec(ctx.getPackageName().toCharArray())).getAlgorithm());
    }
}
