package zoo

import android.app.Activity
import android.os.Bundle
import android.util.Log

/** Runs every case when started with the extra zoo=run (DESIGN A.11). */
class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (intent.getStringExtra("zoo") != "run") return
        val all = CaseRegistry.ALL + DebugCases.EXTRA
        all.forEachIndexed { i, c ->
            try {
                c.run(this)
            } catch (t: Throwable) {
                Log.d("zoo", "case#$i threw ${t.javaClass.name}")
            }
        }
        Log.d("zoo", "done ${all.size}")
    }
}
