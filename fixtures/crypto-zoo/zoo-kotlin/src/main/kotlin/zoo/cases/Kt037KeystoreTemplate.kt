package zoo.cases

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import javax.crypto.KeyGenerator
import zoo.Case
import zoo.Zoo

/** kt037: KeyGenParameterSpec.Builder("zoo_auth") AES-256 GCM, StrongBox, user auth -> key template (KEY_TEMPLATE). */
class Kt037KeystoreTemplate : Case {
    override fun run(ctx: Context) {
        val b = KeyGenParameterSpec.Builder("zoo_auth", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
        if (Build.VERSION.SDK_INT >= 28) b.setIsStrongBoxBacked(true)
        val g = KeyGenerator.getInstance("AES", "AndroidKeyStore")
        g.init(b.build())
        Zoo.log("kt037", g.algorithm)
    }
}
