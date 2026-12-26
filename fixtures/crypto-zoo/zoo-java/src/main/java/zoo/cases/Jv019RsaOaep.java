package zoo.cases;

import android.content.Context;
import javax.crypto.Cipher;
import zoo.Case;
import zoo.Zoo;

/** jv019: Cipher RSA/ECB/OAEPPadding (JCA default parameters: SHA-1, MGF1 SHA-1). */
public final class Jv019RsaOaep implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPPadding");
        Zoo.log("jv019", c.getAlgorithm() + "@" + c.getProvider().getName());
    }
}
