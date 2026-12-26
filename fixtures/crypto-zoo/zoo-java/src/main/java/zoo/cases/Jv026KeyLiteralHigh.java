package zoo.cases;

import android.content.Context;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv026: SecretKeySpec with a literal 32-byte high-entropy AES key (FIND-HARDCODED-KEY; fingerprint allowed). Test value only. */
public final class Jv026KeyLiteralHigh implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        byte[] k = {
            (byte) 0x8f, (byte) 0x3a, (byte) 0xd1, (byte) 0x5c, (byte) 0x72, (byte) 0xe9, (byte) 0x0b, (byte) 0x46,
            (byte) 0xa4, (byte) 0x1d, (byte) 0xf8, (byte) 0x63, (byte) 0x2e, (byte) 0xb7, (byte) 0x95, (byte) 0xc0,
            (byte) 0x57, (byte) 0xe2, (byte) 0x19, (byte) 0x8d, (byte) 0xfb, (byte) 0x34, (byte) 0x6a, (byte) 0x0e,
            (byte) 0xc3, (byte) 0x71, (byte) 0x9f, (byte) 0x28, (byte) 0xd6, (byte) 0x4b, (byte) 0xb1, (byte) 0x85,
        };
        SecretKeySpec key = new SecretKeySpec(k, "AES");
        Zoo.log("jv026", key.getAlgorithm());
    }
}
