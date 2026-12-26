package zoo.shade.bc.jce.provider;

import java.security.Provider;
import zoo.shade.bc.jcajce.provider.config.ProviderConfiguration;
import zoo.shade.bc.jcajce.provider.util.AlgorithmProvider;

/**
 * Case 048: a 3-class stub shaped like a shaded Bouncy Castle (a Provider subclass whose constructor passes "BC").
 * Not Bouncy Castle code; it registers no algorithms.
 */
public final class BouncyCastleProvider extends Provider implements ProviderConfiguration {
    public static final String PROVIDER_NAME = "BC";
    private static final String INFO = "BouncyCastle Security Provider v1.70";

    @SuppressWarnings("deprecation")
    public BouncyCastleProvider() {
        super(PROVIDER_NAME, 1.70, INFO);
        AlgorithmProvider.configure(this);
    }

    @Override
    public String name() {
        return PROVIDER_NAME;
    }
}
