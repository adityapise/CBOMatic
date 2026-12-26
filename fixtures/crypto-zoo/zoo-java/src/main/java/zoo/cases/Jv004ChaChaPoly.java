package zoo.cases;

import android.content.Context;
import android.os.Build;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv004: Cipher literal ChaCha20/Poly1305/NoPadding (API 28+) -> ChaCha20-Poly1305. */
public final class Jv004ChaChaPoly implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        if (Build.VERSION.SDK_INT < 28) {
            Zoo.log("jv004", "skipped");
            return;
        }
        Cipher c = Cipher.getInstance("ChaCha20/Poly1305/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(Zoo.rnd(32), "ChaCha20"), new IvParameterSpec(Zoo.rnd(12)));
        Zoo.log("jv004", Zoo.hex(c.doFinal(new byte[] {4})));
    }
}
