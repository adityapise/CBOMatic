package zoo.cases;

import android.content.Context;
import javax.crypto.KeyGenerator;
import zoo.Case;
import zoo.Zoo;

/** jv014: KeyGenerator HmacSHA512 -> HMAC-SHA-512. */
public final class Jv014HmacKeyGen implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        KeyGenerator g = KeyGenerator.getInstance("HmacSHA512");
        Zoo.log("jv014", g.generateKey().getAlgorithm());
    }
}
