package zoo.cases;

import android.content.Context;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import zoo.Case;
import zoo.Zoo;

/** jv035: new SecureRandom(constant seed) (constant seed; supplemental on Android 7+). */
public final class Jv035SeededCtor implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        SecureRandom r = new SecureRandom("zoo-seed-035".getBytes(StandardCharsets.UTF_8));
        Zoo.log("jv035", r.nextInt());
    }
}
