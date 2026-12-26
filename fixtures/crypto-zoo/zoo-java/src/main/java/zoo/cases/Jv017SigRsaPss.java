package zoo.cases;

import android.content.Context;
import java.security.Signature;
import zoo.Case;
import zoo.Zoo;

/** jv017: Signature SHA384withRSA/PSS -> RSASSA-PSS with SHA-384. */
public final class Jv017SigRsaPss implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        Signature s = Signature.getInstance("SHA384withRSA/PSS");
        Zoo.log("jv017", s.getAlgorithm() + "@" + s.getProvider().getName());
    }
}
