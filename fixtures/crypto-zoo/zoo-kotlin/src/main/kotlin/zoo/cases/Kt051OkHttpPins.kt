package zoo.cases

import android.content.Context
import zoo.Case
import zoo.Zoo

/** kt051: OkHttp-style pin strings as plain constants (pin regex; PIN-SHA1). Made-up hashes. No OkHttp code. */
class Kt051OkHttpPins : Case {
    override fun run(ctx: Context) {
        Zoo.log("kt051", "$HOST $PIN_SHA256 $PIN_SHA1")
    }

    companion object {
        const val HOST = "api.zoo.example"
        const val PIN_SHA256 = "sha256/j3d0mD7YECyg9RAVAt4lDbc48kkIQBTf0TVgyCH1FIk="
        const val PIN_SHA1 = "sha1/Kw7VzxkKgbhCVUza0jnBnGCIY3U="
    }
}
