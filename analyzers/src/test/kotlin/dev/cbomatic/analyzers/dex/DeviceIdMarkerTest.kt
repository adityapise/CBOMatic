package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.dex.Track.findings
import dev.cbomatic.analyzers.dex.Track.sites
import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.Purpose
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Appendix C step 5: values from android_id or Build.* carry the device-id marker. */
class DeviceIdMarkerTest {
    private fun hashedIntoKey(source: String) = """
        $source
        invoke-virtual {v5}, Ljava/lang/String;->getBytes()[B
        move-result-object v6
        const-string v0, "SHA-256"
        invoke-static {v0}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;
        move-result-object v4
        invoke-virtual {v4, v6}, Ljava/security/MessageDigest;->update([B)V
        invoke-virtual {v4}, Ljava/security/MessageDigest;->digest()[B
        move-result-object v1
        const-string v3, "AES"
        new-instance v2, Ljavax/crypto/spec/SecretKeySpec;
        invoke-direct {v2, v1, v3}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
        return-void
    """

    private val androidId = """
        const-string v7, "android_id"
        invoke-static {v8, v7}, Landroid/provider/Settings${'$'}Secure;->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;
        move-result-object v5
    """

    private fun digest(body: String) = findings(body, 10).filterIsInstance<AlgorithmUse>().first { it.sinkApi == "MessageDigest.getInstance" }

    @Test
    fun `android_id hashed into a key gives KDF_INPUT_DEVICE_ID`() {
        val d = digest(hashedIntoKey(androidId))
        assertEquals(Purpose.KEY_DERIVATION, d.purpose)
        assertEquals(listOf(AlgFlag.KDF_INPUT_DEVICE_ID), d.flags)
        val update = sites(hashedIntoKey(androidId), 10).first { it.methodName == "update" }
        assertEquals(listOf(null, ConstantTracker.DEVICE_ID), update.argSources)
    }

    @Test
    fun `Build fields are device identifiers too`() {
        val d = digest(hashedIntoKey("sget-object v5, Landroid/os/Build;->SERIAL:Ljava/lang/String;"))
        assertTrue(AlgFlag.KDF_INPUT_DEVICE_ID in d.flags)
        val fp = digest(hashedIntoKey("sget-object v5, Landroid/os/Build${'$'}VERSION;->RELEASE:Ljava/lang/String;"))
        assertTrue(AlgFlag.KDF_INPUT_DEVICE_ID in fp.flags)
    }

    @Test
    fun `another settings key or a digest not used as a key gets no device flag`() {
        val other = androidId.replace("android_id", "bluetooth_name")
        assertEquals(emptyList(), digest(hashedIntoKey(other)).flags)
        val notKdf = hashedIntoKey(androidId).substringBefore("move-result-object v1") + "return-void"
        val d = digest(notKdf)
        assertEquals(Purpose.UNKNOWN to emptyList<AlgFlag>(), d.purpose to d.flags, "marker only; no flag without a KDF")
        assertEquals(ConstantTracker.DEVICE_ID, sites(notKdf, 10).first { it.methodName == "update" }.argSources[1])
    }
}
