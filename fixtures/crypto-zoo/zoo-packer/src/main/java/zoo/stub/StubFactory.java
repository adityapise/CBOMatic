package zoo.stub;

import android.app.AppComponentFactory;
import android.content.pm.ApplicationInfo;
import dalvik.system.InMemoryDexClassLoader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.zip.ZipFile;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** The packer stub: decrypts the app's DEX file from assets/ in memory and gives Android a class loader for it. */
public final class StubFactory extends AppComponentFactory {
    @Override
    public ClassLoader instantiateClassLoader(ClassLoader cl, ApplicationInfo info) {
        try (ZipFile apk = new ZipFile(info.sourceDir);
                InputStream in = apk.getInputStream(apk.getEntry("assets/classes2.dex.enc"))) {
            return new InMemoryDexClassLoader(ByteBuffer.wrap(decrypt(in)), cl);
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] decrypt(InputStream in) throws IOException, GeneralSecurityException {
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        for (int n = in.read(buf); n >= 0; n = in.read(buf)) {
            all.write(buf, 0, n);
        }
        Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
        SecretKeySpec key = new SecretKeySpec("droidcbom-packer".getBytes(StandardCharsets.UTF_8), "AES");
        c.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(new byte[16]));
        return c.doFinal(all.toByteArray());
    }
}
