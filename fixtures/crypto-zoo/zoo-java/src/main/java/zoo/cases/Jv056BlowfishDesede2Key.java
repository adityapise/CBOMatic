package zoo.cases;

import android.content.Context;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import zoo.Case;
import zoo.Zoo;

/** jv056: Blowfish/CBC/PKCS5Padding (WEAK-BLOWFISH) and DESede with a 16-byte (2-key, 112-bit) key spec (WEAK-3DES-ENC). */
public final class Jv056BlowfishDesede2Key implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        Cipher bf = Cipher.getInstance("Blowfish/CBC/PKCS5Padding");
        bf.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(Zoo.rnd(16), "Blowfish"), new IvParameterSpec(Zoo.rnd(8)));
        Zoo.log("jv056", Zoo.hex(bf.doFinal(new byte[] {56})));
        Cipher des = Cipher.getInstance("DESede/ECB/PKCS5Padding");
        des.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(Zoo.rnd(16), "DESede"));
        Zoo.log("jv056", Zoo.hex(des.doFinal(new byte[] {56})));
    }
}
