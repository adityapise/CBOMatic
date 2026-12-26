package zoo.shade.bc.jcajce.provider.util

import java.security.Provider

/** Case 048 stub, shaped like org.bouncycastle.jcajce.provider.util.AlgorithmProvider. Registers nothing. */
object AlgorithmProvider {
    @JvmStatic
    fun configure(p: Provider) {
        p["zoo.stub"] = "true"
    }
}
