package okhttp3.internal.cache

import java.security.MessageDigest
import zoo.Zoo

/** Case 024 helper (MD5, like the OkHttp cache key): lives in the allowlisted package okhttp3.internal.cache (A.16 hashing-purpose allowlist). Not OkHttp code. */
object ZooCacheKey {
    @JvmStatic
    fun key(url: String): String = Zoo.hex(MessageDigest.getInstance("MD5").digest(url.toByteArray(Charsets.UTF_8)))
}
