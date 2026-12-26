package zoo.cases

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import zoo.Case
import zoo.Zoo

/** kt038: second Keystore alias "zoo_rsa_default" WITHOUT setKeySize -> Keystore default RSA 2048 (M0 F4), source=default. */
class Kt038KeystoreDefault : Case {
    override fun run(ctx: Context) {
        val spec = KeyGenParameterSpec.Builder("zoo_rsa_default", KeyProperties.PURPOSE_DECRYPT)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .build()
        val g = KeyPairGenerator.getInstance("RSA", "AndroidKeyStore")
        g.initialize(spec)
        Zoo.log("kt038", g.algorithm)
    }
}
