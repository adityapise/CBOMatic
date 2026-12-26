package zoo.cases;

import android.content.Context;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLSession;
import zoo.Case;
import zoo.Zoo;

/** jv047: HostnameVerifier anonymous class whose verify returns constant true (FIND-HOSTNAME-ALL). */
public final class Jv047HostnameAll implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        HostnameVerifier v = new HostnameVerifier() {
            @Override
            public boolean verify(String hostname, SSLSession session) {
                return true;
            }
        };
        Zoo.log("jv047", v.verify("zoo.example", null));
    }
}
