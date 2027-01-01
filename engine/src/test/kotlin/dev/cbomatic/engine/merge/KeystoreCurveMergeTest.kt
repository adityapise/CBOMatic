package dev.cbomatic.engine.merge

import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.KeyTemplateFound
import dev.cbomatic.api.KeyTemplateProps
import dev.cbomatic.api.Location
import dev.cbomatic.api.PrivateKeyFound
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.attribute.ownerHint
import dev.cbomatic.engine.policy.Fx
import kotlin.test.Test
import kotlin.test.assertEquals

/** F02f: a Keystore key and its algorithm come from the same curve. */
class KeystoreCurveMergeTest {
    private fun key(curve: String?, size: Int?, source: String, offset: Long = 10) = KeyTemplateFound(
        Location("classes.dex", "Lcom/example/app/Keys;->gen()V", offset), ownerHint("com.example.app.Keys"), Usage.CALLED, Confidence.HIGH, "dex", "a", "EC",
        KeyTemplateProps("a", size, source, listOf("SIGN"), emptyList(), emptyList(), emptyList(), null, null, null, null), curve = curve,
    )

    private fun check(f: KeyTemplateFound, name: String, size: Int?, source: String) {
        val assets = Fx.merge(listOf(f)).assets
        val k = assets.single { it.type == AssetType.KEY_TEMPLATE }.props as KeyTemplateProps
        val a = assets.single { it.type == AssetType.ALGORITHM }.props as AlgorithmProps
        assertEquals(size to source, k.size to k.sizeSource, "$f")
        assertEquals(name to size, a.registryName to a.keySize, "$f")
    }

    @Test
    fun `the curve decides name, size and source`() {
        check(key("secp521r1", null, "unknown"), "EC-P-521", 521, "observed")
        check(key("secp224r1", null, "unknown"), "EC-P-224", 224, "observed")
        check(key("secp384r1", 256, "observed"), "EC-P-384", 384, "observed")
        check(key("ed25519", 256, "observed"), "EC-Curve25519", null, "unknown")
        check(key("brainpoolP384r1", 384, "observed"), "EC", 384, "observed")
        check(key(null, 256, "default"), "EC-P-256", 256, "default")
        check(key(null, null, "unknown"), "EC", null, "unknown")
    }

    @Test
    fun `256 bits next to a curve that cannot be read is no P-256, other sizes are unique`() {
        check(key(null, 256, "observed").copy(curveUnread = true), "EC", 256, "observed")
        check(key(null, 384, "observed").copy(curveUnread = true), "EC-P-384", 384, "observed")
        check(key(null, 256, "observed"), "EC-P-256", 256, "observed")
    }

    private fun private(oid: String, size: Int, hash: String) =
        PrivateKeyFound(Location("assets/$hash.pem", null, 0), null, Usage.CONFIG, Confidence.HIGH, "material", "EC", size, hash.repeat(32), oid)

    @Test
    fun `a merged algorithm lists every raw curve, and says when a key names none`() {
        val brainpool256 = private("1.3.36.3.3.2.8.1.1.7", 256, "ab")
        val unread = key(null, 256, "observed").copy(curveUnread = true)
        val cases = listOf(
            listOf(brainpool256, unread) to "1.3.36.3.3.2.8.1.1.7,unknown",
            listOf(private("1.3.132.0.32", 224, "ab"), private("1.3.36.3.3.2.8.1.1.5", 224, "cd")) to "1.3.132.0.32,1.3.36.3.3.2.8.1.1.5",
            listOf(brainpool256, private("1.3.36.3.3.2.8.1.1.7", 256, "cd")) to "1.3.36.3.3.2.8.1.1.7",
        )
        for ((findings, raw) in cases) for (order in listOf(findings, findings.reversed())) {
            val a = Fx.merge(order).assets.single { it.type == AssetType.ALGORITHM }.props as AlgorithmProps
            assertEquals(raw, a.properties["cbomatic:rawCurve"], "$order")
        }
    }

    private fun rawCurve(vararg curves: String?) = Fx.merge(
        curves.mapIndexed { i, c -> Fx.call("com.example.app.K$i", "EC", "x", if (c == null) emptyMap() else mapOf("curve" to c), offset = 4L + i) },
    ).assets.single { it.type == AssetType.ALGORITHM }.let { (it.props as AlgorithmProps).properties["cbomatic:rawCurve"] }

    @Test
    fun `a curve name survives an EC use that names none, and many names are cut`() {
        assertEquals("brainpoolP256r1", rawCurve("brainpoolP256r1"))
        assertEquals("brainpoolP256r1,unknown", rawCurve("brainpoolP256r1", null))
        assertEquals("brainpoolP256r1,unknown", rawCurve(null, "brainpoolP256r1"))
        assertEquals(null, rawCurve(null, null))
        assertEquals((1..8).joinToString(",") { "curve$it" }, rawCurve(*Array(8) { "curve${it + 1}" }))
        assertEquals((1..8).joinToString(",") { "curve$it" } + ",unknown", rawCurve(*Array(9) { "curve${it + 1}" }))
    }

    @Test
    fun `a private key has the curve it names, never one guessed from its size`() {
        val cases = listOf(
            Triple("1.3.132.0.32", 224, "EC" to "1.3.132.0.32"), // secp224k1
            Triple("1.3.36.3.3.2.8.1.1.5", 224, "EC" to "1.3.36.3.3.2.8.1.1.5"), // brainpoolP224r1
            Triple("1.3.132.0.31", 192, "EC" to "1.3.132.0.31"), // secp192k1
            Triple("1.3.132.0.10", 256, "EC-secp256k1" to "secp256k1"),
            Triple("1.2.840.10045.3.1.7", 256, "EC-P-256" to "P-256"),
            Triple("1.3.132.0.33", 224, "EC-P-224" to "P-224"),
        )
        for ((oid, size, expected) in cases) {
            val f = PrivateKeyFound(Location("assets/k.pem", null, 0), null, Usage.CONFIG, Confidence.HIGH, "material", "EC", size, "ab".repeat(32), oid)
            val assets = Fx.merge(listOf(f)).assets
            val k = assets.single { it.type == AssetType.KEY }.props as KeyProps
            val a = assets.single { it.type == AssetType.ALGORITHM }.props as AlgorithmProps
            assertEquals(expected, a.registryName to k.curve, oid)
            assertEquals(size to size, k.size to a.keySize, oid)
        }
    }

    @Test
    fun `one alias, a default and a named P-256 - observed wins in any order`() {
        val all = listOf(key(null, 256, "default", 10), key("secp256r1", null, "unknown", 20), key("secp384r1", null, "unknown", 30))
        val assets = Fx.merge(all).assets
        assertEquals(assets, Fx.merge(all.reversed()).assets)
        val keys = assets.filter { it.type == AssetType.KEY_TEMPLATE }.map { it.props as KeyTemplateProps }
        assertEquals(setOf(256 to "observed", 384 to "observed"), keys.map { it.size to it.sizeSource }.toSet())
    }
}
