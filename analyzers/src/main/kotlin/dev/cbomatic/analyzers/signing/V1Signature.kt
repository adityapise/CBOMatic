package dev.cbomatic.analyzers.signing

import java.util.Locale
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cms.CMSException
import org.bouncycastle.cms.CMSSignedData

/** One v1 signature block file (`META-INF/CERT.RSA`): certificates and the signer's digest algorithm OID. */
public class V1Block(
    public val entry: String,
    /** `rsa`, `dsa` or `ec`: the file extension, lower case like other certificate files (§8.3). */
    public val extension: String,
    public val certificates: List<ByteArray>,
    public val digestOid: String?,
)

/** What `META-INF/` holds: digest attribute names used in `MANIFEST.MF` entry sections, and the signature blocks. */
public class V1Info(public val manifestDigests: List<String>, public val blocks: List<V1Block>, public val problems: List<String>) {
    public val present: Boolean get() = blocks.isNotEmpty()

    /** §5.4: every entry digest in `MANIFEST.MF` is SHA-1 (no `SHA-256-Digest`). */
    public val sha1Only: Boolean get() = manifestDigests.isNotEmpty() && manifestDigests.all { it in SHA1_NAMES }

    public companion object {
        private val SHA1_NAMES = setOf("SHA1-DIGEST", "SHA-1-DIGEST")
    }
}

/**
 * v1 / JAR signature reader (§5.4): `MANIFEST.MF` digest names and the PKCS#7 blocks (`.RSA`/`.DSA`/`.EC`), parsed
 * with Bouncy Castle CMS only. Nothing is verified here: certificates go through [KeyLimits] first.
 */
public object V1Signature {
    public const val MALFORMED: String = "V1-SIGNATURE-MALFORMED"
    public const val MANIFEST: String = "META-INF/MANIFEST.MF"
    private val BLOCK = Regex("^META-INF/[^/]+\\.(RSA|DSA|EC)$", RegexOption.IGNORE_CASE)

    public fun isBlockFile(path: String): Boolean = BLOCK.matches(path)

    /** [read] gives an entry's bytes or null; [paths] are the container's entry paths. */
    public fun read(paths: List<String>, read: (String) -> ByteArray?): V1Info {
        val digests = read(MANIFEST)?.let(::manifestDigests).orEmpty()
        val problems = mutableListOf<String>()
        val blocks = paths.filter(::isBlockFile).sorted().mapNotNull { p ->
            val bytes = read(p) ?: return@mapNotNull null
            parse(p, bytes).also { if (it == null) problems += MALFORMED }
        }
        return V1Info(digests, blocks, problems.distinct())
    }

    /** Attribute names ending in `-Digest` in the entry sections (after the main section), upper case, sorted. */
    internal fun manifestDigests(mf: ByteArray): List<String> {
        val text = String(mf, Charsets.UTF_8).replace("\r\n", "\n").replace('\r', '\n')
        val sections = text.split("\n\n").drop(1)
        return sections.flatMap { s ->
            s.lines().filter { !it.startsWith(" ") }.mapNotNull { line ->
                line.substringBefore(':', "").trim().uppercase(Locale.ROOT).takeIf { it.endsWith("-DIGEST") }
            }
        }.distinct().sorted()
    }

    private fun parse(entry: String, bytes: ByteArray): V1Block? = try {
        val cms = CMSSignedData(bytes)
        @Suppress("UNCHECKED_CAST")
        val certs = (cms.certificates.getMatches(null) as Collection<X509CertificateHolder>).map { it.encoded }
        val digest = cms.signerInfos.signers.firstOrNull()?.digestAlgOID
        V1Block(entry, entry.substringAfterLast('.').lowercase(Locale.ROOT), certs, digest)
    } catch (_: CMSException) {
        null
    } catch (_: RuntimeException) {
        // Bouncy Castle throws unchecked exceptions on bad ASN.1.
        null
    }
}
