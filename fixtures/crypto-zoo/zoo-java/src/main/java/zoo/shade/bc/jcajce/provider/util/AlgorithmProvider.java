package zoo.shade.bc.jcajce.provider.util;

import java.security.Provider;

/** Case 048 stub, shaped like org.bouncycastle.jcajce.provider.util.AlgorithmProvider. Registers nothing. */
public final class AlgorithmProvider {
    private AlgorithmProvider() {
    }

    public static void configure(Provider p) {
        p.put("zoo.stub", "true");
    }
}
