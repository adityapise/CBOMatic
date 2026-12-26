package m008;
import org.cyclonedx.parsers.JsonParser;
import org.cyclonedx.Version;
import java.io.File;
// M0-08: does cyclonedx-core 13.5.0 still parse and validate when networknt 3.0.9 wins conflict resolution?
public class Interop {
    public static void main(String[] a) throws Exception {
        File f = new File(a[0]);
        var bom = new JsonParser().parse(f);
        System.out.println("parse OK: components=" + (bom.getComponents() == null ? 0 : bom.getComponents().size()));
        try {
            var errs = new JsonParser().validate(f, Version.VERSION_17);
            System.out.println("validate OK: errors=" + errs.size());
        } catch (Throwable t) { System.out.println("validate FAILED: " + t); }
    }
}
