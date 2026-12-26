package zoo.media;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;

/** Reads every media file once: an ordinary app with large files, one digest call and no protector. */
public final class MediaActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[8192];
            for (String name : getAssets().list("media")) {
                try (InputStream in = getAssets().open("media/" + name)) {
                    for (int n = in.read(buf); n >= 0; n = in.read(buf)) {
                        md.update(buf, 0, n);
                    }
                }
            }
            Log.d("zoo", "media " + md.digest().length);
        } catch (IOException | GeneralSecurityException e) {
            Log.d("zoo", "media failed");
        }
    }
}
