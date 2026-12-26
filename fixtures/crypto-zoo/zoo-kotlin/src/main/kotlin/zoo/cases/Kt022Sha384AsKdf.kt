package zoo.cases

import android.content.Context
import java.security.MessageDigest
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt022: MessageDigest SHA-384 of a constant flows into SecretKeySpec -> SHA-384, purpose key-derivation (WEAK-DIGEST-AS-KDF). */
class Kt022Sha384AsKdf : Case {
    override fun run(ctx: Context) {
        val md = MessageDigest.getInstance("SHA-384")
        val key = SecretKeySpec(md.digest("zoo-passphrase-022".toByteArray(Charsets.UTF_8)), "AES")
        Zoo.log("kt022", key.algorithm + "/" + key.encoded.size)
    }
}
