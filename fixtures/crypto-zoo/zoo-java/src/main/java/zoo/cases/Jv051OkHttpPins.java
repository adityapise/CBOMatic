package zoo.cases;

import android.content.Context;
import zoo.Case;
import zoo.Zoo;

/** jv051: OkHttp-style pin strings as plain constants (pin regex; PIN-SHA1). Made-up hashes. No OkHttp code. */
public final class Jv051OkHttpPins implements Case {
    static final String HOST = "api.zoo.example";
    static final String PIN_SHA256 = "sha256/j3d0mD7YECyg9RAVAt4lDbc48kkIQBTf0TVgyCH1FIk=";
    static final String PIN_SHA1 = "sha1/Kw7VzxkKgbhCVUza0jnBnGCIY3U=";

    @Override
    public void run(Context ctx) throws Exception {
        Zoo.log("jv051", HOST + " " + PIN_SHA256 + " " + PIN_SHA1);
    }
}
