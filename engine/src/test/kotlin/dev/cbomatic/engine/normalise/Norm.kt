package dev.cbomatic.engine.normalise

import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.IdentityKeys
import dev.cbomatic.api.Location
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.attribute.ownerHint
import dev.cbomatic.engine.config.EngineDefaults

/** Builds `AlgorithmUse`s as the DEX pass makes them and runs the bundled normaliser on them. */
object Norm {
    val registry: Registry = Registry.bundled()
    val android = EngineDefaults.bundled().settings().thresholds.android
    val normaliser = Normaliser(registry, android)

    fun use(
        raw: ArgValue,
        sink: String = "Cipher.getInstance",
        params: Map<String, ArgValue> = emptyMap(),
        flags: List<AlgFlag> = emptyList(),
    ) = AlgorithmUse(
        Location("classes.dex", "Lcom/example/A;->m()V", 1), ownerHint("com.example"), Usage.CALLED, Confidence.HIGH, "dex",
        sink, raw, null, params.toSortedMap(), flags.sorted(), null,
    )

    fun all(raw: String, sink: String = "Cipher.getInstance", params: Map<String, String> = emptyMap(), flags: List<AlgFlag> = emptyList()): List<AlgorithmProps> =
        normaliser.normalise(use(ArgValue.Const(raw), sink, params.mapValues { ArgValue.Const(it.value) }, flags))

    fun one(raw: String, sink: String = "Cipher.getInstance", params: Map<String, String> = emptyMap(), flags: List<AlgFlag> = emptyList()): AlgorithmProps =
        all(raw, sink, params, flags).single()

    fun identity(p: AlgorithmProps): String = IdentityKeys.of(p)

    const val CIPHER = "Cipher.getInstance"
    const val SIGNATURE = "Signature.getInstance"
    const val KPG = "KeyPairGenerator.getInstance"
    const val KEYGEN = "KeyGenerator.getInstance"
    const val KEY_AGREEMENT = "KeyAgreement.getInstance"
    const val MAC = "Mac.getInstance"
    const val DIGEST = "MessageDigest.getInstance"
    const val SKF = "SecretKeyFactory.getInstance"
    const val RANDOM = "SecureRandom.getInstance"
    const val KEYSTORE = "KeyStore.getInstance"
}
