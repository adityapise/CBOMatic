package okhttp3.internal.cache;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import zoo.Zoo;

/** Case 024 helper (MD5, like the OkHttp cache key): lives in the allowlisted package okhttp3.internal.cache (A.16 hashing-purpose allowlist). Not OkHttp code. */
public final class ZooCacheKey {
    private ZooCacheKey() {
    }

    public static String key(String url) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return Zoo.hex(md.digest(url.getBytes(StandardCharsets.UTF_8)));
    }
}
