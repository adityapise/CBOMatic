package zoo.feature

import android.app.Activity
import android.os.Bundle
import android.util.Log

/** Runs case kt054 of the dynamic-feature module when started with the extra zoo=run (A.11). */
class FeatureActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (intent.getStringExtra("zoo") != "run") return
        try {
            Kt054HmacSha384().run(this)
        } catch (t: Throwable) {
            Log.d("zoo", "kt054 threw ${t.javaClass.name}")
        }
    }
}
