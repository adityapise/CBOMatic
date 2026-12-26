package zoo.cases;

import android.content.Context;
import javax.crypto.KeyAgreement;
import zoo.Case;
import zoo.Zoo;

/** jv044 (Miss, v0.2 row 3): algorithm from an instance field set in the constructor -> KeyAgreement ECDH. */
public final class Jv044MissInstanceField implements Case {
    private final String alg;

    public Jv044MissInstanceField() {
        this.alg = "ECDH";
    }

    @Override
    public void run(Context ctx) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance(alg);
        Zoo.log("jv044", ka.getAlgorithm());
    }
}
