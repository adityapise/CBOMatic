package zoo.cases;

import android.content.Context;
import java.security.Signature;
import zoo.Case;
import zoo.Zoo;

/** jv015: Signature SHA256withECDSA -> ECDSA with SHA-256. */
public final class Jv015SigEcdsa implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        Zoo.log("jv015", s.getAlgorithm() + "@" + s.getProvider().getName());
    }
}
