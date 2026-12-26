package zoo.cases;

import android.content.Context;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv011 (negative, row 2): static field written in clinit AND in a method -> Mac algorithm is runtime-determined. */
public final class Jv011StaticWrittenTwice implements Case {
    static String macAlg = "HmacSHA224";

    static void legacy(boolean on) {
        if (on) {
            macAlg = "HmacMD5";
        }
    }

    @Override
    public void run(Context ctx) throws Exception {
        legacy(ctx.getApplicationInfo().targetSdkVersion < 0);
        Mac m = Mac.getInstance(macAlg);
        m.init(new SecretKeySpec(Zoo.rnd(28), macAlg));
        Zoo.log("jv011", Zoo.hex(m.doFinal(new byte[] {11})));
    }
}
