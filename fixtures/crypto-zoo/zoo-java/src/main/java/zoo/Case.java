package zoo;

import android.content.Context;

/** One crypto-zoo case (DESIGN A.11). Each case produces an asset identity no other case produces (CASES.md). */
public interface Case {
    void run(Context ctx) throws Exception;
}
