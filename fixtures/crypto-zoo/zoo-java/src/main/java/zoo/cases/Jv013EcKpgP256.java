package zoo.cases;

import android.content.Context;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import zoo.Case;
import zoo.Zoo;

/** jv013: KeyPairGenerator EC + ECGenParameterSpec("secp256r1") -> EC P-256. */
public final class Jv013EcKpgP256 implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();
        Zoo.log("jv013", kp.getPublic().getFormat());
    }
}
