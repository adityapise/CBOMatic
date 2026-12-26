package zoo.cases;

import android.content.Context;
import java.security.MessageDigest;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv023: SHA-1 output flows into a Mac (purpose integrity); the Mac is HMAC-SHA-256. */
public final class Jv023Sha1IntoMac implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        byte[] h = md.digest(Zoo.rnd(8));
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(Zoo.rnd(32), "HmacSHA256"));
        mac.update(h);
        Zoo.log("jv023", Zoo.hex(mac.doFinal()));
    }
}
