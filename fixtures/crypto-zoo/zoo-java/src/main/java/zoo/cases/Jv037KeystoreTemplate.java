package zoo.cases;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import javax.crypto.KeyGenerator;
import zoo.Case;
import zoo.Zoo;

/** jv037: KeyGenParameterSpec.Builder("zoo_auth") AES-256 GCM, StrongBox, user auth -> key template (KEY_TEMPLATE). */
public final class Jv037KeystoreTemplate implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder("zoo_auth",
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true);
        if (android.os.Build.VERSION.SDK_INT >= 28) {
            b.setIsStrongBoxBacked(true);
        }
        KeyGenerator g = KeyGenerator.getInstance("AES", "AndroidKeyStore");
        g.init(b.build());
        Zoo.log("jv037", g.getAlgorithm());
    }
}
