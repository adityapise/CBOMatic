package zoo;

import android.util.Log;
import java.security.SecureRandom;

/** Helpers shared by the cases. No crypto API here except a no-argument SecureRandom (not a sink, §5.1.4). */
public final class Zoo {
    private static final SecureRandom RNG = new SecureRandom();

    private Zoo() {
    }

    /** Runtime-random bytes: a key or IV that is NOT a constant. */
    public static byte[] rnd(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    /** Every case logs its result so R8 cannot treat the value as dead. */
    public static void log(String id, Object value) {
        Log.d("zoo", id + " " + value);
    }

    public static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) {
            sb.append(Character.forDigit((x >> 4) & 0xf, 16)).append(Character.forDigit(x & 0xf, 16));
        }
        return sb.toString();
    }
}
