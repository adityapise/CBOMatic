package dev.droidcbom.demobank

import android.util.Base64
import java.security.KeyFactory
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher

/** RSA PKCS#1 v1.5 payload encryption to a server public key shipped as base64 SPKI (RSA 2048, test key). */
object PayloadEncryptor {
    private const val SERVER_SPKI =
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvzxxSKE/szv2Wth5mnXaZnqrY9NuTBrth0dRJ1i7Ou5EQwLZjnE64wTfdXKu5ELkNi9mxFRO5VrupApRAQqBw4htn2b+fPi7wKXXFi2YQueDZBbWIQrG1gKaJOwMyQYDQX9v90B4+FYA5zlGb2d0gha8c8ZL7SjtpFn6BOPVog+oS/+YF+x3t6051lbap8GcU2OJsqKVa4VL2dH2L0jfn8qRDCrEvXz9DVBfpXt+DJ5lDr6CUlOnGkhaxrmDUi21s+XC+izi+sxeBm/JTwmoQbrvh814p9832oQWEzxGgPQ63q5YA9VEdPLr4BjLCpNumLJ1ew67FJ/mPcq+I71+eQIDAQAB"

    fun encrypt(payload: ByteArray): ByteArray {
        val pub = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(Base64.decode(SERVER_SPKI, Base64.DEFAULT)))
        val c = Cipher.getInstance("RSA/ECB/PKCS1Padding")
        c.init(Cipher.ENCRYPT_MODE, pub)
        return c.doFinal(payload)
    }
}
