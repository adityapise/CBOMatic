package zoo;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import java.util.List;

/** Runs every case when started with the extra zoo=run (DESIGN A.11). */
public final class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (!"run".equals(getIntent().getStringExtra("zoo"))) {
            return;
        }
        List<Case> all = CaseRegistry.ALL;
        for (int i = 0; i < all.size(); i++) {
            try {
                all.get(i).run(this);
            } catch (Throwable t) {
                Log.d("zoo", "case#" + i + " threw " + t.getClass().getName());
            }
        }
        Log.d("zoo", "done " + all.size());
    }
}
