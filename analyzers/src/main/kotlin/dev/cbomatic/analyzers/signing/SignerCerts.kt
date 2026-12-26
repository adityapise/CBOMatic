package dev.cbomatic.analyzers.signing

import dev.cbomatic.analyzers.cert.bc
import java.time.Instant
import java.util.Locale
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x500.style.IETFUtils
import org.bouncycastle.asn1.x509.Certificate

/** Small facts read from a signer certificate that already passed [KeyLimits] (ASN.1 only, no verify). */
public object SignerCerts {
    /** A.16 debug signer: subject DN equals `C=US, O=Android, CN=Android Debug`, RDN order ignored, case-insensitive. */
    private val DEBUG = setOf(BCStyle.C.id to "us", BCStyle.O.id to "android", BCStyle.CN.id to "android debug")

    public fun isDebug(der: ByteArray): Boolean = read(der) { cert ->
        val atoms = cert.subject.rdNs.flatMap { rdn ->
            rdn.typesAndValues.map { it.type.id to IETFUtils.valueToString(it.value).lowercase(Locale.ROOT) }
        }
        atoms.size == DEBUG.size && atoms.toSet() == DEBUG
    } ?: false

    public fun notAfter(der: ByteArray): Instant? = read(der) { it.endDate.date.toInstant() }

    /** The encoded SubjectPublicKeyInfo. */
    public fun spki(der: ByteArray): ByteArray? = read(der) { it.subjectPublicKeyInfo.encoded }

    /** Bouncy Castle decodes names and times only when they are read, so [fact] runs inside the guard too. */
    private inline fun <T> read(der: ByteArray, fact: (Certificate) -> T): T? =
        bc { fact(Certificate.getInstance(ASN1Primitive.fromByteArray(der))) }
}
