package zoo.cases;

import android.content.Context;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv025: SecretKeySpec with a literal 16-byte low-entropy (sequential) AES key (FIND-HARDCODED-KEY, low-entropy). */
public final class Jv025KeyLiteralLow implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        byte[] k = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
        SecretKeySpec key = new SecretKeySpec(k, "AES");
        Zoo.log("jv025", key.getAlgorithm());
    }
}
