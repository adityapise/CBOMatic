package zoo

import android.util.Log
import java.security.SecureRandom

/** Helpers shared by the cases. No crypto API here except a no-argument SecureRandom (not a sink, §5.1.4). */
object Zoo {
    private val rng = SecureRandom()

    /** Runtime-random bytes: a key or IV that is NOT a constant. */
    @JvmStatic
    fun rnd(n: Int): ByteArray = ByteArray(n).also { rng.nextBytes(it) }

    /** Every case logs its result so R8 cannot treat the value as dead. */
    @JvmStatic
    fun log(id: String, value: Any?) {
        Log.d("zoo", "$id $value")
    }

    @JvmStatic
    fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }
}
