package zoo.cases;

import android.content.Context;
import java.nio.charset.StandardCharsets;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv027: HMAC key from getBytes() of the literal "1234567890123456" (low-entropy; the §10 #6 leak canary). */
public final class Jv027KeyFromString implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        SecretKeySpec key = new SecretKeySpec("1234567890123456".getBytes(StandardCharsets.UTF_8), "HmacSHA256");
        Zoo.log("jv027", key.getAlgorithm());
    }
}
