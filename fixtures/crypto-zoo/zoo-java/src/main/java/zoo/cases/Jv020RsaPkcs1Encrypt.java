package zoo.cases;

import android.content.Context;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import javax.crypto.Cipher;
import zoo.Case;
import zoo.Zoo;

/** jv020: Cipher RSA/ECB/PKCS1Padding + init(ENCRYPT_MODE) (WEAK-RSA-PKCS1V15-ENC); key from KeyPairGenerator RSA 3072. */
public final class Jv020RsaPkcs1Encrypt implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(3072);
        KeyPair kp = g.generateKeyPair();
        Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        c.init(Cipher.ENCRYPT_MODE, kp.getPublic());
        Zoo.log("jv020", c.doFinal(new byte[] {20}).length);
    }
}
