package zoo.cases;

import android.content.Context;
import java.security.Security;
import zoo.Case;
import zoo.Zoo;
import zoo.shade.bc.jce.provider.BouncyCastleProvider;

/** jv048: Security.insertProviderAt(shaded BouncyCastleProvider stub, 1) -> provider-subclass detection under zoo.shade.bc. */
public final class Jv048ShadedBcProvider implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        int pos = Security.insertProviderAt(new BouncyCastleProvider(), 1);
        Zoo.log("jv048", pos);
        Security.removeProvider("BC");
    }
}
