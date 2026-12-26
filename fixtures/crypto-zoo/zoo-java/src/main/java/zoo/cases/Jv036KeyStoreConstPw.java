package zoo.cases;

import android.content.Context;
import java.io.ByteArrayInputStream;
import java.security.KeyStore;
import zoo.Case;
import zoo.Zoo;

/** jv036: KeyStore.getInstance("PKCS12").load(stream, "changeit".toCharArray()) (FIND-KEYSTORE-CONST-PW; leak canary). */
public final class Jv036KeyStoreConstPw implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try {
            ks.load(new ByteArrayInputStream(new byte[0]), "changeit".toCharArray());
        } catch (Exception e) {
            Zoo.log("jv036", "load failed (expected: empty stream)");
        }
        Zoo.log("jv036", ks.getType());
    }
}
