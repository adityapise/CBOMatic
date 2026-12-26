package zoo.cases;

import android.content.Context;
import okhttp3.internal.cache.ZooCacheKey;
import zoo.Case;
import zoo.Zoo;

/** jv024: MD5 cache key (like the OkHttp HTTP cache) computed inside an allowlisted package name (okhttp3.internal.cache., A.16) -> purpose cache-key; LEGACY-MD5-OTHER at INFO (§10 #5). */
public final class Jv024CacheKey implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        Zoo.log("jv024", ZooCacheKey.key("https://zoo.example/024"));
    }
}
