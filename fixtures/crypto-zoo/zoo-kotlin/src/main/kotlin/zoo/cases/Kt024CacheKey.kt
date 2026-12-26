package zoo.cases

import android.content.Context
import okhttp3.internal.cache.ZooCacheKey
import zoo.Case
import zoo.Zoo

/** kt024: MD5 cache key (like the OkHttp HTTP cache) computed inside an allowlisted package name (okhttp3.internal.cache., A.16) -> purpose cache-key; LEGACY-MD5-OTHER at INFO (§10 #5). */
class Kt024CacheKey : Case {
    override fun run(ctx: Context) {
        Zoo.log("kt024", ZooCacheKey.key("https://zoo.example/024"))
    }
}
