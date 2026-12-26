package zoo.cases;

import android.content.Context;
import javax.net.ssl.SSLContext;
import zoo.Case;
import zoo.Zoo;

/** jv055 (known false positive): SSLContext.getInstance("SSL") and ("TLS") -> no WEAK-TLS-LT12 (Conscrypt aliases). */
public final class Jv055SslTlsAliases implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        SSLContext a = SSLContext.getInstance("SSL");
        SSLContext b = SSLContext.getInstance("TLS");
        Zoo.log("jv055", a.getProtocol() + " " + b.getProtocol());
    }
}
