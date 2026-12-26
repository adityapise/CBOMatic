package zoo.cases;

import android.content.Context;
import zoo.Case;
import zoo.Zoo;

/** jv050: the case lives in res/xml/network_security_config.xml (shared/); this class only logs that it is referenced. */
public final class Jv050NscReference implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        Zoo.log("jv050", ctx.getApplicationInfo().targetSdkVersion);
    }
}
