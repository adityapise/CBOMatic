package zoo.cases

import android.content.Context
import android.provider.Settings
import java.security.MessageDigest
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt039: Settings.Secure ANDROID_ID -> SHA-256 -> SecretKeySpec (device-id marker; WEAK-DIGEST-AS-KDF HIGH). */
class Kt039DeviceIdKey : Case {
    override fun run(ctx: Context) {
        val id = Settings.Secure.getString(ctx.contentResolver, "android_id")
        val md = MessageDigest.getInstance("SHA-256")
        val key = SecretKeySpec(md.digest(id.toString().toByteArray(Charsets.UTF_8)), "AES")
        Zoo.log("kt039", key.algorithm)
    }
}
