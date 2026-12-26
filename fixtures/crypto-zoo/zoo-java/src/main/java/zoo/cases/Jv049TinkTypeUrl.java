package zoo.cases;

import android.content.Context;
import zoo.Case;
import zoo.Zoo;

/** jv049: Tink type URL string constant (Tink detection survives renaming). No Tink code is bundled. */
public final class Jv049TinkTypeUrl implements Case {
    static final String TYPE_URL = "type.googleapis.com/google.crypto.tink.AesGcmKey";

    @Override
    public void run(Context ctx) throws Exception {
        Zoo.log("jv049", TYPE_URL);
    }
}
