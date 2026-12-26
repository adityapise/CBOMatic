package zoo.cases;

import android.content.Context;
import java.security.Signature;
import zoo.Case;
import zoo.Zoo;

/** jv042 (Miss, v0.2 caller-argument propagation): algorithm passed through a wrapper parameter -> SHA512withECDSA. */
public final class Jv042MissWrapperParam implements Case {
    static Signature signer(String alg) throws Exception {
        return Signature.getInstance(alg);
    }

    @Override
    public void run(Context ctx) throws Exception {
        Signature s = signer("SHA512withECDSA");
        Zoo.log("jv042", s.getAlgorithm());
    }
}
