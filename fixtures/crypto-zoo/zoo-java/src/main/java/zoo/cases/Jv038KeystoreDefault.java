package zoo.cases;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.security.KeyPairGenerator;
import zoo.Case;
import zoo.Zoo;

/** jv038: second Keystore alias "zoo_rsa_default" WITHOUT setKeySize -> Keystore default RSA 2048 (M0 F4), source=default. */
public final class Jv038KeystoreDefault implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder("zoo_rsa_default", KeyProperties.PURPOSE_DECRYPT)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build();
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA", "AndroidKeyStore");
        g.initialize(spec);
        Zoo.log("jv038", g.getAlgorithm());
    }
}
