package zoo.cases;

import android.content.Context;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import zoo.Case;
import zoo.Zoo;

/** jv040: SSLContext.getInstance("TLSv1.1") + setEnabledProtocols({"TLSv1","TLSv1.2"}) (WEAK-TLS-LT12). Never connects. */
public final class Jv040OldTls implements Case {
    @Override
    public void run(Context ctx) throws Exception {
        SSLContext sc = SSLContext.getInstance("TLSv1.1");
        sc.init(null, null, null);
        SSLSocket s = (SSLSocket) sc.getSocketFactory().createSocket();
        s.setEnabledProtocols(new String[] {"TLSv1", "TLSv1.2"});
        Zoo.log("jv040", String.join(",", s.getEnabledProtocols()));
        s.close();
    }
}
