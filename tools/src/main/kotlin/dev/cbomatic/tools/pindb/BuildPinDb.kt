package dev.cbomatic.tools.pindb

import dev.cbomatic.tools.iana.Csv
import java.io.IOException
import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.security.MessageDigest
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.Locale
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x500.style.IETFUtils
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers

/** `sources.json` next to the CCADB files, as written by `tools/pindb/fetch.sh`. */
@Serializable
public data class SourcesFile(val snapshotDate: String, val sources: List<SourceEntry>)

/** One downloaded file. [role] is `pems`, `records` or `tls-roots`; [file] is a plain file name in the same folder. */
@Serializable
public data class SourceEntry(val role: String, val name: String, val file: String, val url: String, val retrieved: String, val sha256: String)

@Serializable
public data class HeaderSource(val name: String, val url: String, val retrieved: String, val sha256: String)

@Serializable
public data class Header(val pindb: Int, val snapshotDate: String, val sources: List<HeaderSource>, val records: Int, val skipped: Int)

@Serializable
public data class CertOut(
    val certSha256: String,
    val label: String,
    val subject: String,
    val issuer: String,
    val notBefore: String,
    val notAfter: String,
    val caRole: String,
    val stores: List<String>,
    val inPublicRootStore: Boolean,
    val expired: Boolean,
)

/** One pin-db line; the first two fields must stay first (the scan-time loader indexes lines by them). */
@Serializable
public data class RecordOut(
    val spkiSha256b64: String,
    val spkiSha1b64: String,
    val keyAlg: String,
    val curve: String? = null,
    val keySize: Int? = null,
    val certs: List<CertOut>,
    val source: String,
    val licence: String,
)

/** Counts printed after a build; [skipped] by reason. */
public data class BuildStats(val records: Int, val certificates: Int, val skipped: Map<String, Int>, val p256PublicCas: Int, val p256PublicIntermediates: Int)

public class PinDbOutput(public val jsonl: String, public val notice: String, public val stats: BuildStats)

/**
 * Pin-db builder (DESIGN A.12). Reads LOCAL CCADB files only (never downloads): `sources.json` (URLs, retrieval date and
 * SHA-256 of each file; every file is checked against it), the PEM reports (`SHA-256 Fingerprint`,
 * `X.509 Certificate (PEM)`), the V5 records report (type, parent, store status, revocation) and the TLS server
 * authentication root report (`SPKI SHA256`, used to restrict root stores to TLS roots and to cross-check the SPKI hash).
 *
 * Per certificate: certSha256 (checked against the CSV fingerprint), SPKI SHA-256/SHA-1 in base64 (the digest of the
 * SubjectPublicKeyInfo DER, as Android NSC and OkHttp compute pins), subject and issuer (RFC 4514), validity, key
 * algorithm, size and named curve. `caRole` ROOT = root record and self-issued, else INTERMEDIATE. `stores`: for a root
 * the programmes whose status is `Included`, only when the root is in the TLS report; for an intermediate the stores of
 * the root its CCADB parent chain ends at, empty when it or a certificate on the chain is not `Not Revoked`.
 * Records grouped by SPKI SHA-256, sorted by it (byte order); certificates inside by certSha256. UTF-8, `\n`, the
 * output depends only on the input bytes.
 */
public object BuildPinDb {
    public const val FORMAT: Int = 1
    public const val SOURCE: String = "CCADB"
    public const val LICENCE: String = "CDLA-Permissive-2.0"
    public const val LICENCE_URL: String = "https://cdla.dev/permissive-2-0/"
    private const val MAX_DEPTH = 64
    private const val MAX_RSA_BITS = 16384
    private val MAX_RSA_EXPONENT: BigInteger = BigInteger.ONE.shiftLeft(32)
    private const val ROLE_PEMS = "pems"
    private const val ROLE_RECORDS = "records"
    private const val ROLE_TLS = "tls-roots"
    private const val ROOT_TYPE = "Root Certificate"
    private const val NOT_REVOKED = "Not Revoked"
    private const val INCLUDED = "Included"
    private val STORES = listOf("apple" to "Apple Status", "chrome" to "Chrome Status", "microsoft" to "Microsoft Status", "mozilla" to "Mozilla Status")
    private val SAFE_NAME = Regex("^[A-Za-z0-9 ._()-]+$")
    private val HEX64 = Regex("^[0-9A-Fa-f]{64}$")
    private val json = Json { encodeDefaults = true; explicitNulls = false }
    private val sourcesJson = Json { ignoreUnknownKeys = false }

    private val NIST_CURVES = mapOf("1.2.840.10045.3.1.7" to "P-256", "1.3.132.0.34" to "P-384", "1.3.132.0.35" to "P-521")
    private val RFC4514_NAMES = mapOf(
        BCStyle.CN.id to "CN", BCStyle.L.id to "L", BCStyle.ST.id to "ST", BCStyle.O.id to "O", BCStyle.OU.id to "OU",
        BCStyle.C.id to "C", BCStyle.STREET.id to "STREET", BCStyle.DC.id to "DC", BCStyle.UID.id to "UID",
    )

    private class Rec(val type: String, val name: String, val parent: String, val revocation: String, val status: Map<String, String>)

    private class Parsed(val fp: String, val der: ByteArray, val cert: Certificate, val spki: ByteArray, val key: KeyInfo)

    private class KeyInfo(val alg: String, val curve: String?, val size: Int?)

    public fun build(dir: Path, licenceText: String?): PinDbOutput {
        val sources = sourcesJson.decodeFromString(SourcesFile.serializer(), Files.readString(dir.resolve("sources.json")))
        val snapshot = LocalDate.parse(sources.snapshotDate)
        val bytes = sources.sources.associate { s ->
            require(SAFE_NAME.matches(s.file) && !s.file.contains("..")) { "unsafe file name in sources.json: ${s.file}" }
            val b = Files.readAllBytes(dir.resolve(s.file))
            require(sha256Hex(b).equals(s.sha256, ignoreCase = true)) { "SHA-256 of ${s.file} does not match sources.json" }
            s.file to b
        }
        fun files(role: String) = sources.sources.filter { it.role == role }.map { it.file }
        require(files(ROLE_PEMS).isNotEmpty() && files(ROLE_RECORDS).size == 1 && files(ROLE_TLS).size == 1) {
            "sources.json needs at least one '$ROLE_PEMS' file and exactly one '$ROLE_RECORDS' and one '$ROLE_TLS' file"
        }
        val records = readRecords(text(bytes.getValue(files(ROLE_RECORDS).single())))
        val tlsSpki = readTls(text(bytes.getValue(files(ROLE_TLS).single())))
        val skipped = sortedMapOf<String, Int>()
        fun skip(reason: String) = skipped.merge(reason, 1, Int::plus)

        val pems = sortedMapOf<String, String>()
        for (f in files(ROLE_PEMS)) {
            val rows = Csv.parse(text(bytes.getValue(f)))
            val head = rows.first()
            val iFp = col(head, "SHA-256 Fingerprint")
            val iPem = col(head, "X.509 Certificate (PEM)")
            rows.drop(1).forEach { r -> pems.putIfAbsent(r[iFp].trim().uppercase(Locale.ROOT), r[iPem]) }
        }
        val parsed = sortedMapOf<String, Parsed>()
        for ((fp, pem) in pems) {
            if (fp !in records) {
                skip("pem-without-record")
                continue
            }
            val p = parse(fp, pem)
            when {
                p == null -> skip("pem-unparsable")
                !sha256Hex(p.der).equals(fp, ignoreCase = true) -> skip("fingerprint-mismatch")
                p.key.alg.isEmpty() -> skip("key-unsupported")
                else -> parsed[fp] = p
            }
        }
        records.keys.filter { it !in pems }.forEach { _ -> skip("record-without-pem") }
        for ((fp, spkiHex) in tlsSpki) {
            val p = parsed[fp] ?: continue
            check(sha256Hex(p.spki).equals(spkiHex, ignoreCase = true)) { "SPKI SHA-256 of $fp differs from the TLS report" }
        }

        val start = snapshot.atStartOfDay(ZoneOffset.UTC).toInstant()
        val grouped = sortedMapOf<String, MutableList<Pair<Parsed, CertOut>>>()
        val memo = HashMap<String, List<String>>()
        for ((fp, p) in parsed) {
            val recs = records.getValue(fp)
            val root = recs.any { it.type == ROOT_TYPE }
            val name = (recs.firstOrNull { it.type == ROOT_TYPE } ?: recs.first()).name
            val selfIssued = p.cert.subject.encoded.contentEquals(p.cert.issuer.encoded)
            val stores = stores(fp, records, tlsSpki.keys, memo)
            val notAfter = p.cert.endDate.date.toInstant()
            val out = CertOut(
                certSha256 = fp.lowercase(Locale.ROOT),
                label = name.ifBlank { rfc4514(p.cert.subject) },
                subject = rfc4514(p.cert.subject),
                issuer = rfc4514(p.cert.issuer),
                notBefore = iso(p.cert.startDate.date.toInstant()),
                notAfter = iso(notAfter),
                caRole = if (root && selfIssued) "ROOT" else "INTERMEDIATE",
                stores = stores,
                inPublicRootStore = stores.isNotEmpty(),
                expired = notAfter < start,
            )
            grouped.getOrPut(b64(digest("SHA-256", p.spki))) { mutableListOf() } += p to out
        }
        val lines = grouped.map { (sha256b64, certs) ->
            val first = certs.first().first
            certs.forEach { check(it.first.spki.contentEquals(first.spki)) { "SPKI SHA-256 collision" } }
            RecordOut(sha256b64, b64(digest("SHA-1", first.spki)), first.key.alg, first.key.curve, first.key.size,
                certs.map { it.second }.sortedBy { it.certSha256 }, SOURCE, LICENCE)
        }
        val header = Header(
            FORMAT, sources.snapshotDate,
            sources.sources.map { HeaderSource(it.name, it.url, it.retrieved, it.sha256.lowercase(Locale.ROOT)) }.sortedBy { it.name },
            lines.size, skipped.values.sum(),
        )
        val jsonl = buildString {
            append(json.encodeToString(Header.serializer(), header)).append('\n')
            lines.forEach { append(json.encodeToString(RecordOut.serializer(), it)).append('\n') }
        }
        val p256 = lines.filter { it.curve == "P-256" && it.certs.any { c -> c.inPublicRootStore } }
        val stats = BuildStats(
            lines.size, parsed.size, skipped, p256.size,
            p256.count { r -> r.certs.any { it.inPublicRootStore && it.caRole == "INTERMEDIATE" } },
        )
        return PinDbOutput(jsonl, notice(sources, header, licenceText), stats)
    }

    private fun readRecords(text: String): Map<String, List<Rec>> {
        val rows = Csv.parse(text)
        val head = rows.first()
        val iType = col(head, "Certificate Record Type")
        val iName = col(head, "Certificate Name")
        val iFp = col(head, "SHA-256 Fingerprint")
        val iParent = col(head, "Parent SHA-256 Fingerprint")
        val iRev = col(head, "Revocation Status")
        val iStatus = STORES.associate { (store, column) -> store to col(head, column) }
        val out = sortedMapOf<String, MutableList<Rec>>()
        for (r in rows.drop(1)) {
            val fp = r[iFp].trim().uppercase(Locale.ROOT)
            require(HEX64.matches(fp)) { "bad fingerprint in the records report" }
            out.getOrPut(fp) { mutableListOf() } += Rec(r[iType].trim(), r[iName].trim(), r[iParent].trim().uppercase(Locale.ROOT), r[iRev].trim(), iStatus.mapValues { r[it.value].trim() })
        }
        return out
    }

    /** TLS server authentication roots: certificate fingerprint → SPKI SHA-256 (hex). */
    private fun readTls(text: String): Map<String, String> {
        val rows = Csv.parse(text)
        val head = rows.first()
        val iFp = col(head, "SHA-256 Fingerprint")
        val iSpki = col(head, "SPKI SHA256")
        return rows.drop(1).associate { it[iFp].trim().uppercase(Locale.ROOT) to it[iSpki].trim() }.toSortedMap()
    }

    /**
     * Stores of [fp], the union over its records (one certificate can be listed as a root and as an intermediate under
     * another parent): a root record gives its `Included` programmes when it is a TLS root; a non-revoked intermediate
     * record gives the stores of its parent. Memoised; a cycle or a chain deeper than 64 gives nothing.
     */
    private fun stores(fp: String, records: Map<String, List<Rec>>, tlsRoots: Set<String>, memo: MutableMap<String, List<String>>, depth: Int = 0): List<String> {
        memo[fp]?.let { return it }
        if (depth >= MAX_DEPTH) return emptyList()
        memo[fp] = emptyList()
        val out = records[fp].orEmpty().flatMapTo(sortedSetOf()) { rec ->
            when {
                rec.type == ROOT_TYPE -> if (fp in tlsRoots) STORES.map { it.first }.filter { rec.status[it] == INCLUDED } else emptyList()
                rec.revocation != NOT_REVOKED -> emptyList()
                else -> stores(rec.parent, records, tlsRoots, memo, depth + 1)
            }
        }.toList()
        memo[fp] = out
        return out
    }

    private fun parse(fp: String, pem: String): Parsed? = try {
        val body = pem.substringAfter("-----BEGIN CERTIFICATE-----", "").substringBefore("-----END CERTIFICATE-----", "")
        val der = Base64.getMimeDecoder().decode(body.trim())
        val cert = Certificate.getInstance(ASN1Primitive.fromByteArray(der))
        val spki = cert.subjectPublicKeyInfo
        Parsed(fp, der, cert, spki.encoded, keyInfo(spki))
    } catch (_: IOException) {
        null
    } catch (_: IllegalArgumentException) {
        null
    } catch (_: IllegalStateException) {
        null
    } catch (_: ClassCastException) {
        null
    }

    /** RSA (≤ 16384 bits, exponent ≤ 2^32), EC on a named curve, Ed25519/Ed448; anything else has an empty [KeyInfo.alg]. */
    private fun keyInfo(spki: SubjectPublicKeyInfo): KeyInfo {
        val oid = spki.algorithm.algorithm
        return when (oid) {
            PKCSObjectIdentifiers.rsaEncryption, PKCSObjectIdentifiers.id_RSASSA_PSS -> {
                val k = RSAPublicKey.getInstance(spki.parsePublicKey())
                if (k.modulus.bitLength() > MAX_RSA_BITS || k.publicExponent > MAX_RSA_EXPONENT) UNSUPPORTED else KeyInfo("RSA", null, k.modulus.bitLength())
            }
            X9ObjectIdentifiers.id_ecPublicKey -> {
                val curve = spki.algorithm.parameters as? ASN1ObjectIdentifier ?: return UNSUPPORTED
                val params = ECNamedCurveTable.getByOID(curve) ?: return UNSUPPORTED
                KeyInfo("EC", NIST_CURVES[curve.id] ?: ECNamedCurveTable.getName(curve) ?: curve.id, params.curve.fieldSize)
            }
            EdECObjectIdentifiers.id_Ed25519 -> KeyInfo("Ed25519", null, ED25519_BITS)
            EdECObjectIdentifiers.id_Ed448 -> KeyInfo("Ed448", null, ED448_BITS)
            else -> UNSUPPORTED
        }
    }

    private const val ED25519_BITS = 256
    private const val ED448_BITS = 456
    private val UNSUPPORTED = KeyInfo("", null, null)

    /** Same rules as the analyzers' certificate parser: RDNs last to first, short names, RFC 4514 escaping. */
    private fun rfc4514(name: X500Name): String = name.rdNs.reversed().joinToString(",") { rdn ->
        rdn.typesAndValues.joinToString("+") { atv -> "${RFC4514_NAMES[atv.type.id] ?: atv.type.id}=${IETFUtils.valueToString(atv.value)}" }
    }

    private fun notice(sources: SourcesFile, header: Header, licenceText: String?): String = buildString {
        append("CBOMatic pin-db (cbomatic/pindb/pindb.jsonl)\n\n")
        append("This data is derived from the Common CA Database (CCADB), https://www.ccadb.org/.\n")
        append("Snapshot date: ").append(sources.snapshotDate).append(".\n")
        append("Records: ").append(header.records).append("; certificates skipped: ").append(header.skipped).append(".\n\n")
        append("Source reports (retrieved, SHA-256 of the file):\n")
        header.sources.forEach { s -> append("- ").append(s.name).append('\n').append("  ").append(s.url).append('\n').append("  retrieved ").append(s.retrieved).append(", sha256 ").append(s.sha256).append('\n') }
        append('\n')
        append("The CCADB data is made available under the Community Data License Agreement - Permissive,\n")
        append("Version 2.0 (CDLA-Permissive-2.0): ").append(LICENCE_URL).append('\n')
        append("Changes: the reports were reduced to CA public-key hashes, names, validity, root-store\n")
        append("membership and revocation, and regrouped by public key.\n\n")
        append("No endorsement by CCADB or its members is implied.\n\n")
        if (licenceText == null) {
            append("[The full CDLA-Permissive-2.0 text is not yet included: add it as\n")
            append(" tools/src/main/resources/pindb/CDLA-Permissive-2.0.txt and run ./gradlew :tools:buildPinDb again.]\n")
        } else {
            append("---- CDLA-Permissive-2.0 ----\n\n").append(licenceText.replace("\r\n", "\n").trimEnd('\n')).append('\n')
        }
    }

    private fun col(head: List<String>, name: String): Int = head.indexOfFirst { it.trim() == name }.also { require(it >= 0) { "missing column '$name'" } }

    private fun text(b: ByteArray): String = String(b, Charsets.UTF_8)

    private fun iso(i: Instant): String = DateTimeFormatter.ISO_INSTANT.format(i)

    private fun digest(alg: String, b: ByteArray): ByteArray = MessageDigest.getInstance(alg).digest(b)

    private fun b64(b: ByteArray): String = Base64.getEncoder().encodeToString(b)

    internal fun sha256Hex(b: ByteArray): String = digest("SHA-256", b).joinToString("") { "%02x".format(it.toInt() and 0xff) }

    /** Writes `pindb.jsonl` and `NOTICE` into [outDir]; prints the counts. */
    public fun write(ccadb: Path, outDir: Path, licence: Path?) {
        val text = licence?.takeIf { Files.isRegularFile(it) }?.let { Files.readString(it) }
        val out = build(ccadb, text)
        Files.createDirectories(outDir)
        Files.write(outDir.resolve("pindb.jsonl"), out.jsonl.toByteArray(Charsets.UTF_8))
        Files.write(outDir.resolve("NOTICE"), out.notice.toByteArray(Charsets.UTF_8))
        val s = out.stats
        println("pin-db: ${s.records} records, ${s.certificates} certificates, skipped ${s.skipped.values.sum()} ${s.skipped}, " +
            "P-256 public CA keys ${s.p256PublicCas} (with a public intermediate certificate: ${s.p256PublicIntermediates}), " +
            "sha256 ${sha256Hex(out.jsonl.toByteArray(Charsets.UTF_8))}")
    }

    /** `BuildPinDb <ccadbDir> <outDir> [licenceText]`. */
    @JvmStatic
    public fun main(args: Array<String>) {
        require(args.size == 2 || args.size == 3) { "usage: BuildPinDb <ccadbDir> <outDir> [licenceText]" }
        write(Paths.get(args[0]), Paths.get(args[1]), args.getOrNull(2)?.let { Paths.get(it) })
    }
}
