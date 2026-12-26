package zoo.cases

import android.content.Context
import zoo.Case
import zoo.Zoo

/** kt049: Tink type URL string constant (Tink detection survives renaming). No Tink code is bundled. */
class Kt049TinkTypeUrl : Case {
    override fun run(ctx: Context) {
        Zoo.log("kt049", TYPE_URL)
    }

    companion object {
        const val TYPE_URL = "type.googleapis.com/google.crypto.tink.AesGcmKey"
    }
}
