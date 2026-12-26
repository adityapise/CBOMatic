package zoo.cases;

import android.content.Context;
import android.provider.Settings;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv039: Settings.Secure ANDROID_ID -> SHA-256 -> SecretKeySpec (device-id marker; WEAK-DIGEST-AS-KDF HIGH). */
public final class Jv039DeviceIdKey implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        String id = Settings.Secure.getString(ctx.getContentResolver(), "android_id");
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        SecretKeySpec key = new SecretKeySpec(md.digest(String.valueOf(id).getBytes(StandardCharsets.UTF_8)), "AES");
        Zoo.log("jv039", key.getAlgorithm());
    }
}
