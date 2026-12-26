package zoo.cases

import android.content.Context
import java.io.ByteArrayInputStream
import java.security.KeyStore
import zoo.Case
import zoo.Zoo

/** kt036: KeyStore.getInstance("PKCS12").load(stream, "changeit".toCharArray()) (FIND-KEYSTORE-CONST-PW; leak canary). */
class Kt036KeyStoreConstPw : Case {
    override fun run(ctx: Context) {
        val ks = KeyStore.getInstance("PKCS12")
        try {
            ks.load(ByteArrayInputStream(ByteArray(0)), "changeit".toCharArray())
        } catch (e: Exception) {
            Zoo.log("kt036", "load failed (expected: empty stream)")
        }
        Zoo.log("kt036", ks.type)
    }
}
