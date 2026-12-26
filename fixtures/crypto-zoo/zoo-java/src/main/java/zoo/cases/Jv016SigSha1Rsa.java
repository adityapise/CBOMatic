package zoo.cases;

import android.content.Context;
import java.security.Signature;
import zoo.Case;
import zoo.Zoo;

/** jv016: Signature SHA1withRSA -> RSASSA-PKCS1 with SHA-1 (WEAK-SHA1-SIG). */
public final class Jv016SigSha1Rsa implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        Signature s = Signature.getInstance("SHA1withRSA");
        Zoo.log("jv016", s.getAlgorithm() + "@" + s.getProvider().getName());
    }
}
