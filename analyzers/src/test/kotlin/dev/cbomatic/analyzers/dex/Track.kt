package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.dex.sinks.Attribution
import dev.cbomatic.analyzers.dex.sinks.SinkRules
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.RawFinding
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.android.FakeContext

/** Builds a DEX whose `Lcom/bank/T;->m()V` holds [body] and returns its resolved call sites. */
object Track {
    fun index(body: String, registers: Int = 8, vararg extra: String): DexIndex =
        DexIndexer.build(DexBuilder.dex(DexBuilder.cls("Lcom/bank/T;", body = body, registers = registers), *extra), "classes.dex")

    fun sites(body: String, registers: Int = 8, vararg extra: String): List<CallSite> = index(body, registers, *extra).callSites

    /** Argument [pos] (receiver = 0 for instance calls) of the first call to [owner]->[name]. */
    fun arg(sites: List<CallSite>, owner: String, name: String, pos: Int): ArgValue =
        sites.first { it.ownerType == owner && it.methodName == name }.resolvedArgs[pos]

    fun findings(body: String, registers: Int = 8, vararg extra: String): List<RawFinding> {
        val idx = index(body, registers, *extra)
        return SinkRules(FakeContext.BUNDLED_THRESHOLDS.android, Attribution.of(idx)).findings(idx.callSites)
    }

    fun c(v: String): ArgValue = ArgValue.Const(v)

    const val CIPHER = "Ljavax/crypto/Cipher;"
    const val GET_CIPHER = "invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;"
    const val SKS = "Ljavax/crypto/spec/SecretKeySpec;"
    const val NEW_SKS = "invoke-direct {v2, v1, v3}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V"
}
