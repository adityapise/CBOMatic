package dev.droidcbom.e3app;

import android.app.Activity;
import android.os.Bundle;
import javax.crypto.Cipher;

public final class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        try {
            Cipher.getInstance("AES/GCM/NoPadding");
        } catch (Exception e) {
            finish();
        }
    }
}
