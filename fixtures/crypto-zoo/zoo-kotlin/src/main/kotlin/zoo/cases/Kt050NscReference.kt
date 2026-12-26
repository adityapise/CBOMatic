package zoo.cases

import android.content.Context
import zoo.Case
import zoo.Zoo

/** kt050: the case lives in res/xml/network_security_config.xml (shared/); this class only logs that it is referenced. */
class Kt050NscReference : Case {
    override fun run(ctx: Context) {
        Zoo.log("kt050", ctx.applicationInfo.targetSdkVersion)
    }
}
