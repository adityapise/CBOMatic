package dev.cbomatic.engine.attribute

import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.AnalysisOptions
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.Location
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.ProductFacts
import dev.cbomatic.api.Purpose
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.knowledge.KnowledgeLoader

/** A test hint from its text: a path is a native file, anything else a code package. */
fun ownerHint(text: String?): OwnerHint? = text?.let { if ('/' in it) OwnerHint.NativeFile(it) else OwnerHint.CodePackage(it) }

/** Raw findings as the DEX analyzer makes them, for attributor tests. */
object Findings {
    val knowledge = KnowledgeLoader.bundled()

    /** `<cls>->m()V` in classes.dex; [cls] is dotted. */
    fun call(cls: String, alg: ArgValue, api: String = "Cipher.getInstance", purpose: Purpose? = null, file: String = "classes.dex"): AlgorithmUse =
        AlgorithmUse(
            Location(file, "L${cls.replace('.', '/')};->m()V", 4), ownerHint(cls.substringBefore('$')), Usage.CALLED, Confidence.HIGH, "dex", api, alg, null,
            sortedMapOf(), emptyList(), purpose,
        )

    fun lib(name: String, hint: String?, version: String? = null, markers: List<String> = emptyList(), file: String = "classes.dex") =
        LibraryFound(Location(file, null, null), ownerHint(hint), Usage.CAPABILITY, Confidence.HIGH, "dex", name, version, "android", ComponentKind.LIBRARY, emptyList(), emptyList(), markers)

    val product = ProductFacts("com.example.app", null, "1.0", 1, 24, 35, false, false, listOf("com.example.app", "com.example.core"))

    fun options(subject: List<String> = emptyList()) = AnalysisOptions(subject, false, false, "unknown", null)

    fun run(findings: List<RawFinding>, subject: List<String> = emptyList(), signals: List<CoverageSignal> = emptyList()) =
        Attributor(knowledge).attribute(findings, signals, product, options(subject))

    val aesGcm = ArgValue.Const("AES/GCM/NoPadding")
}
