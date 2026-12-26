package dev.cbomatic.analyzers.signing

import dev.cbomatic.analyzers.manifest.ManifestAnalyzer
import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.Analyzer
import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.FactKey
import dev.cbomatic.api.Hashing
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.KeyKind
import dev.cbomatic.api.Location
import dev.cbomatic.api.ModelOrder
import dev.cbomatic.api.Platform
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.api.Purpose
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.SignerCertRef
import dev.cbomatic.api.SigningNotes
import dev.cbomatic.api.Usage
import dev.cbomatic.api.WorkUnit
import java.time.ZoneOffset
import java.util.Base64

/**
 * APK signing (§5.4, §3.3 item 14). One unit per signed archive: the APK, every inner APK of an `.apks`, or the AAB.
 *
 * Order per APK: own block reader (every pair, v2/v3/v3.1/v3.2 signers, lineage), v1 `META-INF/` blocks, then the
 * §4.7 key limits on every certificate and public key, and only if all pass, apksig verification. Findings: signer
 * certificates (role `apk-signer`, every historical lineage key too), signing public keys, one APK signing algorithm
 * per signature algorithm id (flag `APK_SIGNING`), and input facts. AAB: the JAR signature is the upload key (role
 * `upload-key`); PQ signing is not visible in a bundle.
 */
public class SigningAnalyzer : Analyzer {
    override val id: String = ID
    override val version: Int = 1
    override val platforms: Set<Platform> = setOf(Platform.ANDROID)
    override val requires: Set<FactKey<*>> = emptySet()
    override val produces: Set<FactKey<*>> = setOf(SIGNING_FACTS)

    override fun accepts(a: ArtifactView): Boolean = a.kind in KINDS

    override fun units(a: ArtifactView, ctx: AnalysisContext): List<WorkUnit> {
        val containers = if (a.kind.hasApkContainers) a.containers.filter { it.isNotEmpty() && a.rawSize(it) != null } else listOf("")
        return containers.map { c ->
            val entries = a.entries().filter { it.container == c && (it.path == V1Signature.MANIFEST || V1Signature.isBlockFile(it.path)) }
            WorkUnit(id, c.ifEmpty { TOP }, entries, a.rawSize(c) ?: entries.sumOf { it.size })
        }.sortedBy { it.key }
    }

    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult =
        Run(a, ctx, if (unit.key == TOP) "" else unit.key, unit.entries).run()

    /** State of one unit. */
    private inner class Run(val a: ArtifactView, val ctx: AnalysisContext, val c: String, val entries: List<EntryRef>) {
        val aab = a.kind == InputKind.AAB
        val certRole = if (aab) CertRole.UPLOAD_KEY else CertRole.APK_SIGNER
        val keyKind = if (aab) KeyKind.UPLOAD_KEY else KeyKind.SIGNING_KEY
        val blockFile = if (c.isEmpty()) BLOCK_FILE else "$c!/$BLOCK_FILE"
        val nodes = ctx.budgets.asn1NodesPerObject
        val extraAlgs = ctx.knowledge.signingBlocks.signatureAlgorithms

        val findings = mutableListOf<RawFinding>()
        val signals = mutableListOf<CoverageSignal>()
        val diagnostics = mutableListOf<AnalyzerDiagnostic>()
        val signerCerts = sortedSetOf(ModelOrder.signerCert)
        val ranges = mutableListOf<SignerRange>()
        val unsupported = mutableListOf<String>()
        val debugCerts = sortedSetOf<String>()
        val expired = sortedSetOf<String>()

        fun run(): AnalyzerResult {
            val v1 = readV1()
            val raw = if (aab) null else a.rawSize(c)?.let { size -> RawInput(size) { pos, dst, off, len -> a.readRaw(c, pos, dst, off, len) } }
            val block = raw?.let(::readBlock)
            val blocks = block?.pairs.orEmpty().map(::summary)
            val schemeSigners = block?.pairs.orEmpty().mapNotNull { p -> Scheme.of(p.id)?.let { s -> parseSigners(s, p)?.let { s to (p to it) } } }
                .toMap()

            // §4.7: every key and certificate is checked before anything verifies a signature.
            val okSigners = schemeSigners.mapValues { (_, v) -> v.second.filter(::signerWithinLimits) }
            val okV1 = v1.blocks.associateWith { b -> b.certificates.firstOrNull()?.takeIf { certOk(it) } }
            val verified = if (raw != null && unsupported.isEmpty() && (schemeSigners.isNotEmpty() || v1.present)) {
                ApkVerify.verify(raw)?.verified.also { if (it != true) ctx.log.record(ApkVerify.NOT_VERIFIED, c.ifEmpty { a.fileName }) }
            } else {
                null
            }
            if (unsupported.isNotEmpty()) {
                diagnostics += AnalyzerDiagnostic(ID, KEY_UNSUPPORTED, DiagnosticStatus.SKIPPED, listOf(c.ifEmpty { BLOCK_FILE }))
            }

            okSigners.forEach { (scheme, signers) -> signers.forEach { emitSigner(scheme, schemeSigners.getValue(scheme).first, it) } }
            okV1.forEach { (b, cert) -> if (cert != null) emitV1(b, cert) }

            blocks.filter { it.kind == BlockSummary.UNKNOWN }.forEach { s ->
                findings += fact(blockFile, UNKNOWN_BLOCK, "unknown signing block ${s.id}, ${s.size} bytes")
            }
            val v1Only = !aab && v1.present && schemeSigners.isEmpty()
            if (v1Only) findings += fact(blockFile, V1_ONLY, "signed with APK Signature Scheme v1 only")
            val v1Sha1Only = v1Only && v1.sha1Only
            if (v1Sha1Only) findings += fact(V1Signature.MANIFEST.withContainer(), V1_SHA1_ONLY, "v1 only, MANIFEST.MF digests are SHA-1 only")
            val v32 = schemeSigners[Scheme.V32]?.second
            val pair = v32?.let(::hybridPair) ?: false
            if (v32 != null) {
                findings += fact(blockFile, V32_PRESENT, "APK Signature Scheme v3.2 block, ${v32.size} signer(s); checked on Android 17+ with PQC hybrid signing enabled")
                if (pair) {
                    findings += fact(blockFile, V32_HYBRID_PAIR, "v3.2 hybrid pair: one ML-DSA and one classical signer, same SDK range")
                } else {
                    signals += CoverageSignal(ANOMALOUS, "v3.2 block is not two signers of the same SDK range with one ML-DSA signer; no hybrid claim", CoverageLevel.REDUCED, listOf(blockFile))
                }
            }
            val stripped = if (v32 == null) strippedRange(schemeSigners) else null
            stripped?.let { (min, max) ->
                findings += fact(blockFile, V32_STRIPPED, "a v3.0/v3.1 signer expects a v3.2 signing block for SDK $min to ${max ?: "any"}, but none was found")
            }
            if (aab) {
                findings += fact(V1Signature.MANIFEST.withContainer(), AAB_PQ_NOT_VISIBLE, AAB_PQ_TEXT)
                val declared = ctx.options.appSigningCertSha256
                findings += fact(V1Signature.MANIFEST.withContainer(), APP_SIGNING_CERT,
                    declared?.let { "app-signing certificate declared: $it" } ?: "app-signing certificate: unobservable (not-in-artefact)")
            }
            debugCerts.forEach { findings += fact(blockFile, DEBUG_SIGNER, "debug signing certificate $it") }

            ctx.publish(SIGNING_FACTS, SigningFacts(c, blocks, ranges.distinct(), signerCerts.toList(), v1Only, v1Sha1Only, v32 != null, pair,
                stripped != null, debugCerts.isNotEmpty(), expired.toList(), verified, unsupported.isNotEmpty(),
                if (aab) ctx.options.appSigningCertSha256 else null))
            val warnings = if (debugCerts.isNotEmpty()) listOf(ManifestAnalyzer.W001) else emptyList()
            return AnalyzerResult(findings, signals, diagnostics, warnings = warnings)
        }

        fun String.withContainer(): String = EntryRef(c, this, 0, 0, 0, 0).display

        fun readV1(): V1Info {
            val byPath = entries.associateBy { it.path }
            val v1Max = ctx.limits.maxCertBytes.toLong() * ctx.objectLimits.certificatesPerEntry
            return V1Signature.read(byPath.keys.toList()) { p ->
                val e = byPath[p] ?: return@read null
                val max = if (p == V1Signature.MANIFEST) ctx.limits.maxEntryBytes else v1Max
                if (e.size > max) null else a.bytes(e, max)
            }.also { info -> info.problems.forEach { ctx.log.record(it, c.ifEmpty { null }) } }
        }

        fun readBlock(raw: RawInput): SigningBlock? = try {
            SigningBlockReader.read(raw, ctx.limits.maxEntryBytes)
        } catch (e: SigningBlockException) {
            diagnostics += AnalyzerDiagnostic(ID, e.code, DiagnosticStatus.FAILED, listOf(blockFile))
            null
        }

        fun summary(p: SigningBlockPair): BlockSummary {
            val known = ctx.knowledge.signingBlocks.blocks.firstOrNull { it.id == p.hexId }
            return when {
                known != null -> BlockSummary(p.hexId, known.name, known.kind, p.size)
                Scheme.of(p.id) != null -> BlockSummary(p.hexId, null, BlockSummary.SIGNATURE, p.size)
                else -> BlockSummary(p.hexId, null, BlockSummary.UNKNOWN, p.size)
            }
        }

        fun parseSigners(s: Scheme, p: SigningBlockPair): List<BlockSigner>? = try {
            SigningBlockReader.signers(s, p.value)
        } catch (e: SigningBlockException) {
            diagnostics += AnalyzerDiagnostic(ID, e.code, DiagnosticStatus.FAILED, listOf(blockFile))
            null
        }

        fun certOk(der: ByteArray): Boolean = when (val k = KeyLimits.checkCertificate(der, ctx.limits, nodes)) {
            is KeyCheck.Ok -> true
            is KeyCheck.Unsupported -> false.also { unsupported += k.reason }
        }

        fun signerWithinLimits(s: BlockSigner): Boolean {
            val certs = s.certificates.all(::certOk)
            val lineage = try {
                s.lineage().all { certOk(it.certificate) }
            } catch (e: SigningBlockException) {
                diagnostics += AnalyzerDiagnostic(ID, e.code, DiagnosticStatus.FAILED, listOf(blockFile))
                true
            }
            val key = when (val k = KeyLimits.checkSpki(s.publicKey, ctx.limits, nodes)) {
                is KeyCheck.Ok -> true
                is KeyCheck.Unsupported -> false.also { unsupported += k.reason }
            }
            return certs && lineage && key && s.certificates.isNotEmpty()
        }

        fun emitSigner(scheme: Scheme, pair: SigningBlockPair, s: BlockSigner) {
            val range = if (scheme.hasSdkRange) " API ${s.minSdk}-${s.maxSdk}" else ""
            val loc = Location(blockFile, "${scheme.label} signer ${s.index + 1}$range", pair.offset)
            val cert = s.certificates.first()
            val key = KeyLimits.checkSpki(s.publicKey, ctx.limits, nodes) as? KeyCheck.Ok ?: return
            val algs = s.signatureAlgorithms.distinct().map { SigningAlgorithms.name(it, extraAlgs) }
            ranges += SignerRange(scheme.label, s.minSdk, s.maxSdk, Hashing.sha256Hex(cert), algs.sorted())
            emitCert(loc, cert, null)
            findings += PublicKeyFound(loc, HINT, Usage.CONFIG, Confidence.HIGH, ID, b64(s.publicKey), keyKind)
            s.signatureAlgorithms.distinct().forEach { algId ->
                findings += algorithm(loc.copy(symbol = "${loc.symbol}, algorithm ${SigningAlgorithms.hex(algId)}"), SigningAlgorithms.name(algId, extraAlgs), key, "${SINK_PREFIX}${scheme.label}")
            }
            s.lineage().forEachIndexed { i, node ->
                emitCert(Location(blockFile, "${scheme.label} signer ${s.index + 1} lineage ${i + 1}", pair.offset), node.certificate, null)
            }
        }

        fun emitV1(b: V1Block, cert: ByteArray) {
            val loc = Location(b.entry.withContainer(), if (aab) "JAR signature (upload key)" else "v1 signer", null)
            emitCert(loc, cert, b.extension)
            val spki = SignerCerts.spki(cert) ?: return
            findings += PublicKeyFound(loc, HINT, Usage.CONFIG, Confidence.HIGH, ID, b64(spki), keyKind)
            val key = KeyLimits.checkSpki(spki, ctx.limits, nodes) as? KeyCheck.Ok ?: return
            ranges += SignerRange(if (aab) "jar" else "v1", null, null, Hashing.sha256Hex(cert), listOfNotNull(SigningAlgorithms.v1Name(b.digestOid, key.algorithm)))
            SigningAlgorithms.v1Name(b.digestOid, key.algorithm)?.let { name ->
                findings += algorithm(loc, name, key, if (aab) SINK_JAR else "${SINK_PREFIX}v1")
            }
        }

        fun emitCert(loc: Location, der: ByteArray, ext: String?) {
            val sha = Hashing.sha256Hex(der)
            signerCerts += SignerCertRef(sha, certRole)
            if (SignerCerts.isDebug(der)) debugCerts += sha
            SignerCerts.notAfter(der)?.let { if (it.isBefore(ctx.asOf.atStartOfDay(ZoneOffset.UTC).toInstant())) expired += sha }
            findings += CertificateFound(loc, HINT, Usage.CONFIG, Confidence.HIGH, ID, b64(der), certRole, ext)
        }

        fun algorithm(loc: Location, name: String, key: KeyCheck.Ok, sink: String): AlgorithmUse {
            val params = sortedMapOf<String, ArgValue>()
            key.size?.takeIf { key.curve == null }?.let { params["keySize"] = ArgValue.Const(it.toString()) }
            key.curve?.let { params["curve"] = ArgValue.Const(it) }
            if (name == SigningAlgorithms.ML_DSA && key.algorithm.startsWith("ML-DSA-")) params["paramSet"] = ArgValue.Const(key.algorithm)
            val flags = if (aab) emptyList() else listOf(AlgFlag.APK_SIGNING)
            return AlgorithmUse(loc, HINT, Usage.CONFIG, Confidence.HIGH, ID, sink, ArgValue.Const(name), null, params, flags, Purpose.SIGNATURE)
        }

        /** HYB-APK-V32 content condition (M0-06; AOSP `ApkSignatureSchemeV3Verifier.java:397–421`). */
        fun hybridPair(signers: List<BlockSigner>): Boolean {
            if (signers.size != 2 || signers[0].minSdk != signers[1].minSdk || signers[0].maxSdk != signers[1].maxSdk) return false
            val pq = signers.map { s -> s.signatureAlgorithms.isNotEmpty() && s.signatureAlgorithms.all { SigningAlgorithms.isMlDsa(it, extraAlgs) } }
            val classical = signers.map { s -> s.signatureAlgorithms.isNotEmpty() && s.signatureAlgorithms.none { SigningAlgorithms.isMlDsa(it, extraAlgs) } }
            return (pq[0] && classical[1]) || (pq[1] && classical[0])
        }

        /** SIGN-V32-STRIPPED: the first v3.0/v3.1 signer with the hybrid min-SDK attribute; (min, max or null). */
        fun strippedRange(schemes: Map<Scheme, Pair<SigningBlockPair, List<BlockSigner>>>): Pair<Int, Int?>? =
            listOf(Scheme.V3, Scheme.V31).flatMap { schemes[it]?.second.orEmpty() }.firstNotNullOfOrNull { s ->
                s.attribute(SigningBlockReader.HYBRID_MIN_SDK_ATTR_ID)?.intValue?.let { it to s.attribute(SigningBlockReader.HYBRID_MAX_SDK_ATTR_ID)?.intValue }
            }

        fun fact(file: String, code: String, detail: String): InputFact = InputFact(Location(file, null, null), HINT, Usage.CONFIG, Confidence.HIGH, ID, code, detail)
    }

    public companion object {
        public const val ID: String = "signing"
        public val SIGNING_FACTS: FactKey<SigningFacts> = FactKey("signingFacts", SigningFacts::class)

        public const val HINT: String = "signing"

        /** Display location of the APK Signing Block (it has no entry name; §8.3 [F6]). */
        public const val BLOCK_FILE: String = "APK Signing Block"
        public const val SINK_PREFIX: String = "apk-signature-scheme-"
        public const val SINK_JAR: String = "jar-signature"

        public const val KEY_UNSUPPORTED: String = "SIGNING-KEY-UNSUPPORTED"
        public const val ANOMALOUS: String = "ANOMALOUS-INPUT"

        public const val V1_ONLY: String = "V1_ONLY"
        public const val V1_SHA1_ONLY: String = "V1_SHA1_ONLY"
        public const val V32_PRESENT: String = "V32_PRESENT"
        public const val V32_HYBRID_PAIR: String = "V32_HYBRID_PAIR"
        public const val V32_STRIPPED: String = "V32_STRIPPED"
        public const val UNKNOWN_BLOCK: String = SigningNotes.UNKNOWN_BLOCK
        public const val DEBUG_SIGNER: String = "DEBUG_SIGNER"
        public const val AAB_PQ_NOT_VISIBLE: String = "AAB_PQ_SIGNING_NOT_VISIBLE"
        public const val APP_SIGNING_CERT: String = "APP_SIGNING_CERT"

        /** §5.4: "Not PQ-signed" is not applicable to AAB input. */
        public const val AAB_PQ_TEXT: String = SigningNotes.AAB_PQ

        private const val TOP = "*"
        private val KINDS = setOf(InputKind.APK, InputKind.APKS, InputKind.AAB, InputKind.SPLIT_SET)

        private fun b64(b: ByteArray): String = Base64.getEncoder().encodeToString(b)
    }
}
