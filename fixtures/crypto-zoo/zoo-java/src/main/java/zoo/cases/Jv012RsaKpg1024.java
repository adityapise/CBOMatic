package zoo.cases;

import android.content.Context;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import zoo.Case;
import zoo.Zoo;

/** jv012: KeyPairGenerator RSA + initialize(1024) -> RSA-1024 (WEAK-RSA-LT2048). */
public final class Jv012RsaKpg1024 implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(1024);
        KeyPair kp = g.generateKeyPair();
        Zoo.log("jv012", kp.getPublic().getFormat());
    }
}
