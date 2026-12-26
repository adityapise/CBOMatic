package zoo.shade.bc.jce.provider

import java.security.Provider
import zoo.shade.bc.jcajce.provider.config.ProviderConfiguration
import zoo.shade.bc.jcajce.provider.util.AlgorithmProvider

/**
 * Case 048: a 3-class stub shaped like a shaded Bouncy Castle (a Provider subclass whose constructor passes "BC").
 * Not Bouncy Castle code; it registers no algorithms.
 */
@Suppress("DEPRECATION")
class BouncyCastleProvider : Provider(PROVIDER_NAME, 1.70, "BouncyCastle Security Provider v1.70"), ProviderConfiguration {
    init {
        AlgorithmProvider.configure(this)
    }

    override fun providerName(): String = PROVIDER_NAME

    companion object {
        const val PROVIDER_NAME = "BC"
    }
}
