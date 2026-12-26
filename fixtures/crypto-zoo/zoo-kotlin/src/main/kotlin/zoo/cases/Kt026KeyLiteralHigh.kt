package zoo.cases

import android.content.Context
import javax.crypto.spec.SecretKeySpec
import zoo.Case
import zoo.Zoo

/** kt026: SecretKeySpec with a literal 32-byte high-entropy AES key (FIND-HARDCODED-KEY; fingerprint allowed). Test value only. */
class Kt026KeyLiteralHigh : Case {
    override fun run(ctx: Context) {
        val k = byteArrayOf(
            0x8f.toByte(), 0x3a, 0xd1.toByte(), 0x5c, 0x72, 0xe9.toByte(), 0x0b, 0x46,
            0xa4.toByte(), 0x1d, 0xf8.toByte(), 0x63, 0x2e, 0xb7.toByte(), 0x95.toByte(), 0xc0.toByte(),
            0x57, 0xe2.toByte(), 0x19, 0x8d.toByte(), 0xfb.toByte(), 0x34, 0x6a, 0x0e,
            0xc3.toByte(), 0x71, 0x9f.toByte(), 0x28, 0xd6.toByte(), 0x4b, 0xb1.toByte(), 0x85.toByte(),
        )
        Zoo.log("kt026", SecretKeySpec(k, "AES").algorithm)
    }
}
