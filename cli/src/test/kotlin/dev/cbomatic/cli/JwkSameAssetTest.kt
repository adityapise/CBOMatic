package dev.cbomatic.cli

import dev.cbomatic.fixtures.CertBuilder
import java.math.BigInteger
import java.nio.file.Path
import java.security.KeyPair
import java.security.interfaces.RSAPrivateCrtKey
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.io.TempDir

/** F02c: a key written as PEM and as JWK is one asset with two places. */
class JwkSameAssetTest {
    @TempDir
    lateinit var dir: Path

    private fun url(n: BigInteger): String = Base64.getUrlEncoder().withoutPadding().encodeToString(n.toByteArray().dropWhile { it.toInt() == 0 }.toByteArray())

    private fun jwk(k: KeyPair, private: Boolean): String {
        val p = k.private as RSAPrivateCrtKey
        val d = if (private) ""","d":"${url(p.privateExponent)}"""" else ""
        return """{"kty":"RSA","n":"${url(p.modulus)}","e":"${url(p.publicExponent)}"$d}"""
    }

    @Test
    fun `one private and one public key, each as PEM and as JWK`() {
        val secret = CertBuilder.rsa()
        val shared = CertBuilder.rsa()
        val apk = BaseApp.apk()
            .add("assets/secret.pem", CertBuilder.pem("PRIVATE KEY", secret.private.encoded).toByteArray())
            .add("assets/secret.jwk", jwk(secret, true).toByteArray())
            .add("assets/shared.pem", CertBuilder.pem("PUBLIC KEY", shared.public.encoded).toByteArray())
            .add("assets/shared.jwk", jwk(shared, false).toByteArray())
            .build()
        val scan = HostileScan(dir, "user")
        val (code, rec) = scan.run(apk, "app.apk", listOf("-v"), HostileScan.LISTING)
        assertEquals(0, code, rec.errText)

        val cbom = CbomView(scan.out.resolve("submission/cbom.cdx.json"))
        for (key in listOf("secret", "shared")) {
            // Only the key assets: the RSA algorithm lists the places of every key.
            val keys = cbom.components.filter { it["cryptoProperties"]?.jsonObject?.get("assetType")?.jsonPrimitive?.content == "related-crypto-material" }
            val asset = keys.mapNotNull { c ->
                c["evidence"]?.jsonObject?.get("occurrences")?.jsonArray?.map { it.jsonObject.getValue("location").jsonPrimitive.content }
            }.single { places -> places.any { "assets/$key." in it } }
            assertEquals(listOf("jwk", "pem"), asset.filter { "assets/$key." in it }.map { it.substringAfter("assets/$key.").take(3) }.sorted(), "$asset")
        }
    }
}
