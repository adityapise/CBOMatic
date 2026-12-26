package dev.cbomatic.analyzers.manifest

import dev.cbomatic.analyzers.signing.RawInput
import dev.cbomatic.analyzers.signing.Scheme
import dev.cbomatic.analyzers.signing.SigningBlockException
import dev.cbomatic.analyzers.signing.SigningBlockReader
import dev.cbomatic.analyzers.signing.V1Signature
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.Hashing
import dev.cbomatic.api.Limits
import dev.cbomatic.api.SplitPieceIdentity
import dev.cbomatic.api.SplitPieceInspector
import java.io.IOException

/**
 * Identity of one APK of an installed split set (§4.6), for the engine's ingest check: the manifest through the APK
 * front end (no resource table needed) and the signer certificates of the APK Signing Block (v2 and later), or of the
 * v1 signature when there is no block. Bad input gives null or an empty certificate list, never an exception.
 */
public class AndroidSplitPieceInspector : SplitPieceInspector {
    override fun inspect(view: ArtifactView, limits: Limits): SplitPieceIdentity? {
        val top = view.entries().filter { it.container.isEmpty() }.associateBy { it.path }
        val manifest = top[MANIFEST] ?: return null
        val model = try {
            ApkFrontEnd({ p -> if (p == MANIFEST) view.bytes(manifest, limits.maxEntryBytes) else null }, limits.maxPoolStrings).load().model
        } catch (_: IOException) {
            return null
        } catch (_: RuntimeException) {
            // ParseLimitException, MalformedResourceException and ARSCLib's unchecked exceptions on bad input.
            return null
        }
        return SplitPieceIdentity(
            packageName = model.packageName,
            versionCode = model.versionCode,
            split = model.split,
            requiredSplitTypes = model.requiredSplitTypes,
            splitTypes = model.splitTypes,
            playSplitsRequired = model.playSplitsRequired,
            signerCertSha256 = blockSigners(view, limits).ifEmpty { v1Signers(view, top.keys.toList(), limits) },
        )
    }

    private fun blockSigners(view: ArtifactView, limits: Limits): List<String> {
        val size = view.rawSize("") ?: return emptyList()
        val raw = RawInput(size) { pos, dst, off, len -> view.readRaw("", pos, dst, off, len) }
        return try {
            val block = SigningBlockReader.read(raw, limits.maxEntryBytes) ?: return emptyList()
            block.pairs.flatMap { p -> Scheme.of(p.id)?.let { SigningBlockReader.signers(it, p.value) }.orEmpty() }
                .mapNotNull { it.certificates.firstOrNull() }.map { Hashing.sha256Hex(it) }.distinct().sorted()
        } catch (_: SigningBlockException) {
            emptyList()
        } catch (_: IOException) {
            emptyList()
        }
    }

    private fun v1Signers(view: ArtifactView, paths: List<String>, limits: Limits): List<String> {
        val byPath = view.entries().filter { it.container.isEmpty() }.associateBy { it.path }
        return try {
            V1Signature.read(paths) { p ->
                // Only the certificates are compared: MANIFEST.MF is not needed.
                byPath[p]?.takeIf { p != V1Signature.MANIFEST && it.size <= limits.maxEntryBytes }?.let { view.bytes(it, limits.maxEntryBytes) }
            }.blocks.mapNotNull { it.certificates.firstOrNull() }.map { Hashing.sha256Hex(it) }.distinct().sorted()
        } catch (_: IOException) {
            emptyList()
        } catch (_: RuntimeException) {
            emptyList()
        }
    }

    private companion object {
        const val MANIFEST = "AndroidManifest.xml"
    }
}
