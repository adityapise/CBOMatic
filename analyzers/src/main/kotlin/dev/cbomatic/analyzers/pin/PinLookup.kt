package dev.cbomatic.analyzers.pin

import dev.cbomatic.api.PinDbCert
import dev.cbomatic.api.PinDbResult
import dev.cbomatic.api.PinFound
import dev.cbomatic.api.RawFinding
import java.time.LocalDate
import java.time.ZoneOffset
import java.util.Locale

/**
 * Scan-time pin lookup (A.12 "Use at scan time", §5.3 "Pin → algorithm"). A pin looks up its SPKI hash by its
 * algorithm; on a match the certificate is the first by (1) in a public root store, (2) not expired at the as-of date,
 * (3) latest `notAfter`, (4) `certSha256`.
 */
public object PinLookup {
    /** §5.3 text for a pin that is not a known public CA key. */
    public const val UNKNOWN_TEXT: String = "pinned key unknown (likely leaf or private CA). If this is a leaf key, renewal under shorter " +
        "certificate lifetimes (CA/B SC-081) must keep the key or ship a backup pin first."

    public fun lookup(alg: String, base64: String, asOf: LocalDate, db: PinDb = PinDb.bundled): PinDbResult {
        val record = db.find(alg, base64) ?: return PinDbResult(null, UNKNOWN_TEXT)
        val cert = select(record, asOf)
        return PinDbResult(cert, text(cert))
    }

    /** Every [PinFound] in [findings] with its lookup result; other findings unchanged, order kept. */
    public fun resolveAll(findings: List<RawFinding>, asOf: LocalDate, db: PinDb = PinDb.bundled): List<RawFinding> =
        if (findings.none { it is PinFound }) findings else findings.map { f -> if (f is PinFound) f.copy(pinDb = lookup(f.alg, f.base64, asOf, db)) else f }

    /** The chosen certificate of [record] (A.12 selection order). */
    public fun select(record: PinDbRecord, asOf: LocalDate): PinDbCert {
        val start = asOf.atStartOfDay(ZoneOffset.UTC).toInstant()
        val c = record.certs.sortedWith(
            compareByDescending<PinDbEntryCert> { it.inPublicRootStore }
                .thenBy { it.notAfter < start }
                .thenByDescending { it.notAfter }
                .thenBy { it.certSha256 },
        ).first()
        return PinDbCert(
            certSha256 = c.certSha256,
            label = c.label,
            subject = c.subject,
            issuer = c.issuer,
            notBefore = c.notBefore,
            notAfter = c.notAfter,
            caRole = c.caRole,
            stores = c.stores.sorted(),
            inPublicRootStore = c.inPublicRootStore,
            expired = c.notAfter < start,
            keyAlg = record.keyAlg,
            curve = record.curve,
            keySize = record.keySize,
            spkiSha256 = PinDb.hex(record.spkiSha256b64),
        )
    }

    /** "pinned: <CA name>, ECDSA P-256, role intermediate, in public root store" (§5.3). */
    public fun text(c: PinDbCert): String {
        val store = if (c.inPublicRootStore) "in public root store" else "not in a public root store"
        return "pinned: ${c.label}, ${keyText(c)}, role ${c.caRole.name.lowercase(Locale.ROOT)}, $store"
    }

    /** `ECDSA P-256`, `RSA-2048`, or the algorithm name with its size. */
    public fun keyText(c: PinDbCert): String = when {
        c.keyAlg == "EC" && c.curve != null -> "ECDSA ${c.curve}"
        c.keySize != null && c.keyAlg != "EC" -> "${c.keyAlg}-${c.keySize}"
        else -> c.keyAlg
    }
}
