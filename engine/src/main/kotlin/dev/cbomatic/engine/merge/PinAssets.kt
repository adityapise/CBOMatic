package dev.cbomatic.engine.merge

import dev.cbomatic.api.AssetType
import dev.cbomatic.api.BomRefs
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateProps
import dev.cbomatic.api.CryptoProps
import dev.cbomatic.api.DisplayNames
import dev.cbomatic.api.IdentityKeys
import dev.cbomatic.api.KeyKind
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.PinFound
import dev.cbomatic.api.PinProps

/** The CERT-In Table 9 group an asset is listed in (§8.3). */
public enum class Table9Group { ALGORITHMS, KEYS, PROTOCOLS, CERTIFICATES }

/** An asset before merging (P16a adds occurrences, status and rule hits): identity, bomRef, display name, props, group. */
public data class AssetDraft(
    val type: AssetType,
    val identityKey: String,
    val bomRef: String,
    val name: String,
    val props: CryptoProps,
    val group: Table9Group,
    /** §5.3 pin text, on the PIN draft only. */
    val text: String? = null,
)

/**
 * Assets of one pin after its pin-db lookup (A.12 "Use at scan time", §8.3 Pins):
 * - match: the CA certificate (`cert|<certSha256>`, role PINNED, `fromPinDbOnly`; Certificates group, Certificate
 *   Extension `[F7]`), its public key (`key|public-key|<hex SPKI SHA-256>`, kind `pinned-key-hash`) and the pin with
 *   `matchedCertRef`, listed through its certificate row;
 * - no match (or no lookup): the pin alone, in the Keys group as `pinned key sha256/<first 8 base64 chars>…`, size
 *   `[F7]`. No key asset: only the hash is known (for `sha1/` pins not even the SHA-256).
 */
public object PinAssets {
    public const val PUBLIC_KEY: String = "public-key"
    private const val SHOWN_CHARS = 8

    public fun of(pin: PinFound): List<AssetDraft> {
        val match = pin.pinDb?.match
        val text = pin.pinDb?.text
        if (match == null) return listOf(pinDraft(pin, null, Table9Group.KEYS, keysRowName(pin.alg, pin.base64), text))
        val roles = listOf(CertRole.PINNED)
        val certKey = IdentityKeys.certificate(match.certSha256)
        val certRef = BomRefs.bomRef(AssetType.CERTIFICATE, DisplayNames.certificate(match.label, roles), certKey)
        val cert = CertificateProps(
            sha256 = match.certSha256, serialHex = null, subject = match.subject, issuer = match.issuer,
            notBefore = match.notBefore, notAfter = match.notAfter, roles = roles, caRole = match.caRole, fileExtension = null,
            extensions = emptyList(), inPublicRootStore = match.inPublicRootStore, pinDbLabel = match.label,
            debugSigner = false, fromPinDbOnly = true,
        )
        val keyName = DisplayNames.key(match.keyAlg, match.keySize)
        val keyKey = IdentityKeys.key(PUBLIC_KEY, match.spkiSha256)
        val key = KeyProps(PUBLIC_KEY, match.keySize, match.curve, match.spkiSha256, KeyKind.PINNED_KEY_HASH, null, privateKeyShipped = false)
        return listOf(
            AssetDraft(AssetType.CERTIFICATE, certKey, certRef, match.label, cert, Table9Group.CERTIFICATES),
            AssetDraft(AssetType.KEY, keyKey, BomRefs.bomRef(AssetType.KEY, keyName, keyKey), keyName, key, Table9Group.KEYS),
            pinDraft(pin, certRef, Table9Group.CERTIFICATES, match.label, text),
        )
    }

    /** `pinned key sha256/<first 8 base64 chars>…` (§8.3). */
    public fun keysRowName(alg: String, base64: String): String = "pinned key $alg/${base64.take(SHOWN_CHARS)}…"

    private fun pinDraft(pin: PinFound, certRef: String?, group: Table9Group, name: String, text: String?): AssetDraft {
        val props = PinProps(pin.alg, pin.base64, pin.hosts.distinct().sorted(), pin.source, pin.expiration, pin.pinSetId, pin.pinSetSize, certRef, text)
        val key = IdentityKeys.pin(pin.alg, pin.base64)
        return AssetDraft(AssetType.PIN, key, BomRefs.bomRef(AssetType.PIN, DisplayNames.pin(pin.alg), key), name, props, group, text)
    }
}
