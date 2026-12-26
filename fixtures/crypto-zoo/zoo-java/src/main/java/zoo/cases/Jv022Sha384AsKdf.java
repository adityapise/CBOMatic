package zoo.cases;

import android.content.Context;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv022: MessageDigest SHA-384 of a constant flows into SecretKeySpec -> SHA-384, purpose key-derivation (WEAK-DIGEST-AS-KDF). */
public final class Jv022Sha384AsKdf implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-384");
        byte[] k = md.digest("zoo-passphrase-022".getBytes(StandardCharsets.UTF_8));
        SecretKeySpec key = new SecretKeySpec(k, "AES");
        Zoo.log("jv022", key.getAlgorithm() + "/" + key.getEncoded().length);
    }
}
