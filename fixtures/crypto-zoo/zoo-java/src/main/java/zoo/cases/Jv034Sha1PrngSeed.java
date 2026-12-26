package zoo.cases;

import android.content.Context;
import java.security.SecureRandom;
import zoo.Case;
import zoo.Zoo;

/** jv034: SecureRandom.getInstance("SHA1PRNG") + setSeed(constant); minSdk 24 -> RNG-SEED-SUPPLEMENTAL. */
public final class Jv034Sha1PrngSeed implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        SecureRandom r = SecureRandom.getInstance("SHA1PRNG");
        r.setSeed(0x5eed0034L);
        Zoo.log("jv034", r.nextInt());
    }
}
