package dev.cbomatic.api

import java.util.TreeMap

internal object TestData {
    fun algorithmProps(
        registryName: String? = "AES-128-GCM",
        raw: String = "AES/GCM/NoPadding",
        primitive: String = "ae",
        keySize: Int? = 128,
        paramSet: String? = null,
        curve: String? = null,
        mode: String? = "GCM",
        padding: String? = null,
        digest: String? = null,
    ): AlgorithmProps = AlgorithmProps(
        raw = raw, base = "AES", registryName = registryName, family = "AES", taxonomy = Taxonomy.SYM, primitive = primitive,
        mode = mode, padding = padding, keySize = keySize, paramSet = paramSet, curve = curve, digest = digest, mgfDigest = null,
        tagLengthBits = null, iterations = null, functions = listOf("decrypt", "encrypt"), purpose = null, provider = null,
        oid = null, classicalLevel = null, nistQLevel = null, hndl = Hndl.UNKNOWN, flags = emptyList(),
    )

    fun occurrence(file: String, symbol: String? = null, offset: Long? = null, componentRef: String = "comp:app:x:0000000000000000"): Occurrence =
        Occurrence(componentRef, Location(file, symbol, offset), "javax.crypto.Cipher.getInstance", emptyList(), "dex", Confidence.HIGH, Usage.CALLED)

    fun asset(bomRef: String, key: String, props: CryptoProps, occurrences: List<Occurrence>): Asset = Asset(
        bomRef = bomRef, name = AssetNames.of(props), identity = AssetIdentity(key = key), type = AssetType.ALGORITHM, props = props,
        relations = TreeMap(), occurrences = occurrences, status = Status.QUANTUM_RESISTANT,
        quantumStatus = QuantumStatus.QUANTUM_RESISTANT, statusInheritedFrom = null, ruleHits = emptyList(),
        provenance = TreeMap(), unobservable = TreeMap(),
    )
}
