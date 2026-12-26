package zoo.cases;

import android.content.Context;
import java.security.MessageDigest;
import zoo.Case;
import zoo.Zoo;

/** jv043 (Miss, v0.2 enum tracking): algorithm from an enum constructor argument -> SHA-224. */
public final class Jv043MissEnum implements Case {
    enum Hash {
        H224("SHA-224");

        final String jca;

        Hash(String jca) {
            this.jca = jca;
        }
    }

    @Override
    public void run(Context ctx) throws Exception {
        MessageDigest md = MessageDigest.getInstance(Hash.H224.jca);
        Zoo.log("jv043", Zoo.hex(md.digest(new byte[] {43})));
    }
}
