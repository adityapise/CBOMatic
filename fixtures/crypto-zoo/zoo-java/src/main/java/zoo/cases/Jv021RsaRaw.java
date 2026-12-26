package zoo.cases;

import android.content.Context;
import javax.crypto.Cipher;
import zoo.Case;
import zoo.Zoo;

/** jv021: Cipher RSA/ECB/NoPadding -> textbook RSA, padding raw (WEAK-RSA-RAW). */
public final class Jv021RsaRaw implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/NoPadding");
        Zoo.log("jv021", c.getAlgorithm() + "@" + c.getProvider().getName());
    }
}
