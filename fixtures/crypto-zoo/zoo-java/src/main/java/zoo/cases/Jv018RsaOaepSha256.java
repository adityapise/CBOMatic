package zoo.cases;

import android.content.Context;
import javax.crypto.Cipher;
import zoo.Case;
import zoo.Zoo;

/** jv018: Cipher RSA/ECB/OAEPWithSHA-256AndMGF1Padding, no OAEPParameterSpec (MGF1 digest: M0 F2). */
public final class Jv018RsaOaepSha256 implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        Zoo.log("jv018", c.getAlgorithm() + "@" + c.getProvider().getName());
    }
}
