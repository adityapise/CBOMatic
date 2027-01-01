package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.cert.CertParse
import dev.cbomatic.analyzers.cert.CertificateParser
import dev.cbomatic.analyzers.cert.ParsedCertificate
import dev.cbomatic.analyzers.cert.bc
import dev.cbomatic.analyzers.signing.KeyCheck
import dev.cbomatic.analyzers.signing.KeyLimits
import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.BudgetKind
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.KeyKind
import dev.cbomatic.api.Location
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.PrivateKeyFound
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.api.Purpose
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.Usage
import dev.cbomatic.api.WorkCounter
import java.math.BigInteger
import java.util.Base64
import java.util.Locale
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo

/**
 * Where an embedded object was found (P14b sources): [symbol] (a DEX method, `@string/name`, a JS string label)
 * replaces the PEM/DER label in the finding's location; [offset] is a byte or instruction offset; every finding gets at
 * most [confidence]; [hint] is the owner hint (a code package for DEX).
 */
public data class Origin(val symbol: String?, val offset: Long?, val confidence: Confidence, val hint: OwnerHint?) {
    public companion object {
        /** A whole file (§5.5 "Files" row): labels as symbols, HIGH, no hint. */
        public val FILE: Origin = Origin(null, null, Confidence.HIGH, null)
    }
}

/**
 * Finds crypto material in the bytes of one file (§5.5 Sources row "Files") and in code-adjacent sources (P14b: DEX
 * strings and arrays, string resources, ELF read-only data, JS and Hermes bundles): keystores by header, PEM blocks,
 * DER objects by strict ASN.1 sniffing, and armour-less base64/hex strings of DER. Every object gets its own ASN.1 node
 * budget (`asn1NodesPerObject`) and its nodes count against the unit budget ([BudgetKind.ASN1_NODES]). Private keys
 * give only type, size and the derived public key's SHA-256; their bytes are cleared after use and never reach a
 * finding, a problem code or the log. [problems] holds stable codes only.
 */
public class MaterialScanner(
    private val ctx: AnalysisContext,
    private val analyzer: String,
    private val shown: String,
    fileName: String,
    /** CONFIG; CAPABILITY for DEX outside the ART chain (§5.1.3). */
    private val usage: Usage = Usage.CONFIG,
) {
    private val extension: String? = fileName.substringAfterLast('.', "").lowercase(Locale.ROOT).ifEmpty { null }
    private val limits = ctx.limits
    private val maxObjects = ctx.objectLimits.certificatesPerEntry
    private var origin: Origin = Origin.FILE
    private var embedded = 0

    public val findings: MutableList<RawFinding> = mutableListOf()
    public val problems: MutableList<String> = mutableListOf()

    public fun scan(b: ByteArray) {
        if (b.isEmpty()) return
        origin = Origin.FILE
        val keystore = KeystoreSniffer.sniff(b, extension)
        if (keystore != null) {
            findings += keystore(keystore)
            return
        }
        val text = String(b, Charsets.ISO_8859_1)
        textKeys(text)
        if (PemReader.hasPem(text)) pem(text) else der(b)
    }

    // --- embedded sources (P14b) ----------------------------------------------------------------------------------

    /**
     * A text value (DEX string, string resource, JS literal, binary string run): PEM blocks when it carries armour,
     * otherwise every base64 or hex run of at least [MIN_ENCODED_CHARS] characters whose decoded bytes are exactly one
     * DER object of an [allowed] shape. Runs that decode to anything else are ignored without a diagnostic.
     */
    public fun scanText(text: String, at: Origin, allowed: Set<Shape>) {
        if (text.length < MIN_ENCODED_CHARS) return
        origin = at
        // JavaScript bundles are not read for these (F02c): only the callers that look for PKCS#1 keys.
        if (Shape.PKCS1_PRIVATE in allowed) textKeys(text)
        if (PemReader.hasPem(text)) {
            pem(text)
            return
        }
        for (m in ENCODED_RUN.findAll(text)) {
            val run = m.value
            if (run.length <= maxEncodedChars() && decodings(run).any { tryDer(it, at, allowed) }) continue
            embeddedBase64(run, at, allowed)
        }
    }

    /**
     * Scans [bytes] if they are exactly one DER object of an [allowed] shape. True when they are exactly one DER object
     * of any known shape (a certificate in JS, say): such an object is consumed whole, never searched inside.
     */
    private fun tryDer(bytes: ByteArray, at: Origin, allowed: Set<Shape>): Boolean {
        val top = Der.header(bytes, 0, bytes.size)
        val known = top != null && top.tag == Der.SEQUENCE && top.end == bytes.size && Shapes.of(bytes, top) != Shape.OTHER
        if (!scanDer(bytes, at, allowed)) bytes.fill(0)
        return known
    }

    /**
     * Base64 DER inside a longer run: Hermes string storage and other packed tables put strings next to each other
     * with no separator, so `fooMIIB…=bar` is one run. A DER SEQUENCE in base64 always starts with `M`; at each `M`
     * the first 8 characters give the object's length, and exactly that many bytes are decoded and checked.
     */
    private fun embeddedBase64(run: String, at: Origin, allowed: Set<Shape>) {
        var i = run.indexOf('M')
        while (i >= 0 && run.length - i >= MIN_ENCODED_CHARS) {
            val total = derLength(run, i)
            val chars = total?.let { (it + BASE64_IN - 1) / BASE64_IN * BASE64_OUT }
            if (total != null && chars != null && i + chars <= run.length) {
                val decoded = base64(run.substring(i, i + chars))
                if (decoded != null && tryDer(decoded.copyOf(total).also { decoded.fill(0) }, at, allowed)) {
                    i = run.indexOf('M', i + chars)
                    continue
                }
            }
            i = run.indexOf('M', i + 1)
        }
    }

    /** Total length of the DER SEQUENCE whose base64 starts at [i], from its first 8 characters; null if implausible. */
    private fun derLength(run: String, i: Int): Int? {
        if (i + DER_HEAD_CHARS > run.length) return null
        val h = base64(run.substring(i, i + DER_HEAD_CHARS)) ?: return null
        if (h[0].toInt() and 0xff != Der.SEQUENCE) return null
        val first = h[1].toInt() and 0xff
        val lenBytes = if (first < LONG_FORM) 0 else first - LONG_FORM
        if (first == LONG_FORM || lenBytes > MAX_HEAD_LENGTH_BYTES) return null
        var len = if (lenBytes == 0) first else 0
        for (k in 0 until lenBytes) len = (len shl Byte.SIZE_BITS) or (h[2 + k].toInt() and 0xff)
        val total = 2 + lenBytes + len
        return total.takeIf { it in MIN_DER_BYTES..limits.maxCertBytes }
    }

    private fun base64(s: String): ByteArray? = try {
        Base64.getDecoder().decode(s)
    } catch (_: IllegalArgumentException) {
        null
    }

    /**
     * [der] must be exactly one DER SEQUENCE of an [allowed] shape (a DEX byte array, a decoded string); returns false
     * and reports nothing otherwise. A private key's bytes are cleared.
     */
    public fun scanDer(der: ByteArray, at: Origin, allowed: Set<Shape>): Boolean {
        val top = Der.header(der, 0, der.size) ?: return false
        if (top.tag != Der.SEQUENCE || top.end != der.size) return false
        val shape = Shapes.of(der, top)
        if (shape !in allowed) return false
        if (!countEmbedded()) return true
        origin = at
        if (der.size > limits.maxCertBytes) {
            problems += if (shape == Shape.CERT) CertificateParser.TOO_LARGE else TOO_LARGE
            der.fill(0)
            return true
        }
        derObject(der, shape, loc("DER", null))
        return true
    }

    /**
     * DER objects of an [allowed] shape embedded anywhere in `b[from, to)` (ELF read-only data, HBC files): every
     * SEQUENCE header that fits is checked by shape; a match is scanned and the walk continues after it. [at]'s offset
     * is added to the object's position.
     */
    public fun scanBinary(b: ByteArray, from: Int, to: Int, at: Origin, allowed: Set<Shape>) {
        var p = from
        val end = minOf(to, b.size)
        while (p < end - 1) {
            val top = if (b[p].toInt() and 0xff == Der.SEQUENCE) Der.header(b, p, end) else null
            val shape = top?.takeIf { it.end - it.start >= MIN_DER_BYTES && fewChildren(b, it) }?.let { Shapes.of(b, it) }
            // A header with no key is stepped over by one byte: its length may reach over a real key.
            if (top == null || shape == null || shape !in allowed || PqcKeyHeaders.noKey(b, top.start, top.end) ||
                ClassicKeyChecks.noKey(b, top.start, top.end)
            ) {
                p++
                continue
            }
            if (!countEmbedded()) return
            // After the count, so that the number of curve operations is bounded.
            if (shape == Shape.SPKI && ClassicKeyChecks.offCurve(b, top.start, top.end)) {
                p++
                continue
            }
            origin = at.copy(offset = (at.offset ?: 0L) + p)
            if (top.end - top.start > limits.maxCertBytes) {
                problems += if (shape == Shape.CERT) CertificateParser.TOO_LARGE else TOO_LARGE
            } else {
                derObject(b.copyOfRange(top.start, top.end), shape, loc("DER", null))
            }
            p = top.end
        }
    }

    /**
     * At most [MAX_CHILDREN] direct children that fill [t] exactly. Every candidate shape has fewer, and the bound keeps
     * a binary scan linear: no byte position can make the shape check walk thousands of children.
     */
    private fun fewChildren(b: ByteArray, t: Tlv): Boolean {
        var p = t.valueStart
        var n = 0
        while (p < t.end) {
            if (++n > MAX_CHILDREN) return false
            p = Der.header(b, p, t.end)?.end ?: return false
        }
        return n > 0
    }

    private fun countEmbedded(): Boolean {
        if (embedded >= maxObjects) {
            if (TOO_MANY !in problems) problems += TOO_MANY
            return false
        }
        embedded++
        return true
    }

    /** The hex decoding (an even-length run of hex digits starting like DER), then the base64 decoding, where valid. */
    private fun decodings(run: String): Sequence<ByteArray> = sequence {
        val body = run.trimEnd('=')
        if (run.length == body.length && run.length % 2 == 0 && run.startsWith("30") && run.all { Character.digit(it, HEX) >= 0 }) {
            yield(ByteArray(run.length / 2) { i -> ((Character.digit(run[2 * i], HEX) shl 4) or Character.digit(run[2 * i + 1], HEX)).toByte() })
        }
        if (body.length % BASE64_OUT != 1) {
            base64(body.padEnd((body.length + BASE64_OUT - 1) / BASE64_OUT * BASE64_OUT, '='))?.let { yield(it) }
        }
    }

    /** A location for an object labelled [label]; an embedded source's symbol replaces the label. */
    private fun loc(label: String, offset: Long?): Location = Location(shown, origin.symbol ?: label, origin.offset ?: offset)

    private fun capped(c: Confidence): Confidence = maxOf(c, origin.confidence)

    // --- PEM -------------------------------------------------------------------------------------------------------

    private fun pem(text: String) {
        val blocks = PemReader.read(text, maxPemChars(), maxObjects + 1)
        if (blocks.size > maxObjects) problems += TOO_MANY
        for (blk in blocks.take(maxObjects)) {
            val kind = PEM_KINDS[blk.label] ?: continue
            val loc = loc("PEM ${blk.label} #${blk.index}", null)
            val body = blk.body
            when {
                blk.encrypted && kind.private -> encrypted(loc, ENCRYPTED_TYPES[blk.label] ?: PrivateKeys.ENCRYPTED)
                blk.tooLong -> problems += if (kind == PemKind.CERT) CertificateParser.TOO_LARGE else TOO_LARGE
                body == null -> problems += PEM_MALFORMED
                else -> pemObject(kind, body, loc)
            }
        }
    }

    private fun pemObject(kind: PemKind, body: ByteArray, loc: Location) {
        val top = Der.header(body, 0, body.size)
        if (top == null || top.tag != Der.SEQUENCE) {
            if (kind.private) body.fill(0)
            problems += MALFORMED
            return
        }
        // `TRUSTED CERTIFICATE` (OpenSSL) is the certificate followed by trust settings: only the first object counts.
        val der = if (top.end == body.size) body else body.copyOfRange(0, top.end).also { if (kind.private) body.fill(0) }
        val shape = Shapes.of(der, top)
        when (kind) {
            PemKind.CERT -> if (shape == Shape.CERT) cert(der, loc) else problems += CertificateParser.MALFORMED
            PemKind.PUBLIC -> if (shape == Shape.SPKI) spki(der, loc) else problems += MALFORMED
            PemKind.RSA_PUBLIC -> if (shape == Shape.RSA_PUBLIC) rsaPublic(der, loc) else problems += MALFORMED
            PemKind.ENCRYPTED_PKCS8 -> if (shape == Shape.ENCRYPTED_PKCS8) encrypted(loc, PrivateKeys.ENCRYPTED) else problems += MALFORMED
            PemKind.PKCS8 -> private(der, loc, shape.takeIf { it == Shape.PKCS8 })
            PemKind.RSA_PRIVATE -> private(der, loc, shape.takeIf { it == Shape.PKCS1_PRIVATE })
            PemKind.EC_PRIVATE -> private(der, loc, shape.takeIf { it == Shape.SEC1 })
            PemKind.DSA_PRIVATE -> private(der, loc, shape.takeIf { it == Shape.DSA_PRIVATE })
        }
    }

    // --- DER -------------------------------------------------------------------------------------------------------

    /** Concatenated top-level SEQUENCEs from offset 0; the first bad header or unknown shape ends the walk. */
    private fun der(b: ByteArray) {
        if (b[0].toInt() and 0xff != Der.SEQUENCE) return
        var pos = 0
        var objects = 0
        while (pos < b.size) {
            val top = Der.header(b, pos, b.size)
            if (top == null || top.tag != Der.SEQUENCE) {
                // Only a file that starts like DER (long-form length) is reported; text starting with '0' is not material.
                if (pos == 0 && looksLikeDer(b)) problems += MALFORMED
                return
            }
            val shape = Shapes.of(b, top)
            if (shape == Shape.OTHER) return
            if (objects >= maxObjects) {
                problems += TOO_MANY
                return
            }
            objects++
            val loc = loc("DER object #$objects", pos.toLong())
            if (top.end - top.start > limits.maxCertBytes) {
                // Reported from the header: the oversized object is never copied.
                problems += if (shape == Shape.CERT) CertificateParser.TOO_LARGE else TOO_LARGE
            } else {
                derObject(b.copyOfRange(top.start, top.end), shape, loc)
            }
            pos = top.end
        }
    }

    private fun derObject(der: ByteArray, shape: Shape, loc: Location) {
        when (shape) {
            Shape.CERT -> cert(der, loc)
            Shape.SPKI -> spki(der, loc)
            Shape.RSA_PUBLIC -> rsaPublic(der, loc)
            Shape.ENCRYPTED_PKCS8 -> encrypted(loc, PrivateKeys.ENCRYPTED)
            Shape.PKCS8, Shape.PKCS1_PRIVATE, Shape.SEC1, Shape.DSA_PRIVATE -> private(der, loc, shape)
            Shape.OTHER -> Unit
        }
    }

    private fun looksLikeDer(b: ByteArray): Boolean = b.size >= 2 && (b[1].toInt() and 0xff) >= LONG_FORM

    // --- JWK and XML -----------------------------------------------------------------------------------------------

    /** RSA keys written as JWK or XML `RSAKeyValue`, when [text] is one such document (F02c). */
    private fun textKeys(text: String) {
        val read = RsaTextReader.read(text, maxNumberChars(), maxObjects + 1)
        if (read.tooDeep) problems += WalkStatus.TOO_DEEP.code
        // The reader stops at this many, placeholders included; a key behind them may be left out, so that is said (F02k).
        if (read.keys.size > maxObjects) problems += TOO_MANY
        read.keys.forEachIndexed { i, k -> if (!textKey(k, loc("${k.label} #${i + 1}", k.offset.toLong()))) return }
    }

    /** False once the file has no room for another object. */
    private fun textKey(k: RsaText, loc: Location): Boolean {
        if (k.modulus == null || k.exponent == null) {
            problems += KEY_UNSUPPORTED
            return true
        }
        val url = k.label == JWK
        val n = number(k.modulus, url) ?: return true
        val e = number(k.exponent, url) ?: return true
        // Wrong form, so a placeholder and not a key: too short, or a number no RSA key has.
        if (n.bitLength() <= MIN_MODULUS_BITS || !n.testBit(0) || e.bitLength() < 2 || !e.testBit(0)) return true
        // Only a key takes room: placeholders do not (F02k).
        if (!countEmbedded()) return false
        val algorithm = AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE)
        // A private value shorter than a quarter of the modulus is a placeholder: the key is the public one.
        if (k.privateBytes.toLong() * Byte.SIZE_BITS * PRIVATE_SHARE >= n.bitLength()) {
            emitPrivate(PrivateKeys.rsaNumbers(n, e, algorithm, limits), loc)
        } else {
            val der = bc { SubjectPublicKeyInfo(algorithm, RSAPublicKey(n, e)).encoded }
            if (der == null) problems += MALFORMED else spki(der, loc)
        }
        return true
    }

    /** The number [text] encodes: base64url in a JWK (RFC 7518), base64 in XML; null for anything else. */
    private fun number(text: String, url: Boolean): BigInteger? {
        val body = text.trimEnd('=')
        if (body.isEmpty() || text.length - body.length > 2) return null
        val bytes = try {
            (if (url) Base64.getUrlDecoder() else Base64.getDecoder()).decode(body)
        } catch (_: IllegalArgumentException) {
            return null
        }
        return BigInteger(1, bytes)
    }

    /** A number longer than twice the largest modulus, in characters, is not decoded. */
    private fun maxNumberChars(): Int = limits.maxRsaModulusBits / 2

    // --- objects ---------------------------------------------------------------------------------------------------

    private fun cert(der: ByteArray, loc: Location) {
        val c = counter()
        val parsed = CertificateParser.parse(der, limits, c)
        count(c)
        when (parsed) {
            is CertParse.Rejected -> problems += parsed.code
            is CertParse.Ok -> emitCert(parsed.cert, loc)
        }
    }

    private fun emitCert(c: ParsedCertificate, loc: Location) {
        findings += CertificateFound(loc, origin.hint, usage, capped(Confidence.HIGH), analyzer, b64(c.der), CertRole.EMBEDDED, extension, c.details)
        val params = sortedMapOf<String, ArgValue>()
        when (val k = c.key) {
            is KeyCheck.Ok -> {
                findings += PublicKeyFound(loc, origin.hint, usage, capped(Confidence.HIGH), analyzer, b64(c.spki), KeyKind.EMBEDDED)
                // The signing key is known only for a self-issued certificate.
                if (c.details.selfIssued) {
                    k.size?.takeIf { k.curve == null }?.let { params[KEY_SIZE] = ArgValue.Const(it.toString()) }
                    k.curve?.let { params[CURVE] = ArgValue.Const(it) }
                }
            }
            is KeyCheck.Unsupported -> problems += KEY_UNSUPPORTED
        }
        val flags = listOfNotNull(AlgFlag.SIGNATURE_CONTEXT, AlgFlag.SELF_SIGNATURE.takeIf { c.details.selfIssued }).sorted()
        findings += AlgorithmUse(
            loc, origin.hint, usage, capped(Confidence.HIGH), analyzer, SINK_CERT, ArgValue.Const(c.details.signatureAlgorithm), null,
            params, flags, Purpose.SIGNATURE,
        )
    }

    private fun spki(der: ByteArray, loc: Location) {
        if (PqcKeyHeaders.noKey(der, 0, der.size) || ClassicKeyChecks.noKey(der, 0, der.size) || ClassicKeyChecks.offCurve(der)) {
            problems += MALFORMED
            return
        }
        val c = counter()
        val status = Der.walk(der, c)
        count(c)
        if (status != WalkStatus.OK) {
            problems += status.code
            return
        }
        val info = bc { SubjectPublicKeyInfo.getInstance(ASN1Primitive.fromByteArray(der)) }
        when (val check = info?.let { KeyLimits.checkSpki(it, limits) }) {
            null -> problems += MALFORMED
            is KeyCheck.Ok -> findings += PublicKeyFound(loc, origin.hint, usage, capped(Confidence.HIGH), analyzer, b64(der), KeyKind.EMBEDDED)
            is KeyCheck.Unsupported -> problems += KEY_UNSUPPORTED
        }
    }

    /** PKCS#1 RSAPublicKey, wrapped into a SubjectPublicKeyInfo. */
    private fun rsaPublic(der: ByteArray, loc: Location) {
        val c = counter()
        val status = Der.walk(der, c)
        count(c)
        if (status != WalkStatus.OK) {
            problems += status.code
            return
        }
        val spki = bc {
            SubjectPublicKeyInfo(AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE), RSAPublicKey.getInstance(ASN1Primitive.fromByteArray(der))).encoded
        }
        if (spki == null) problems += MALFORMED else spki(spki, loc)
    }

    /** [shape] null: the PEM label promised a private key the body is not. The bytes are cleared in every case. */
    private fun private(der: ByteArray, loc: Location, shape: Shape?) {
        val c = counter()
        try {
            val status = if (shape == null) WalkStatus.MALFORMED else Der.walk(der, c)
            if (status != WalkStatus.OK) {
                problems += status.code
                return
            }
            val result = when (shape) {
                Shape.PKCS8 -> PrivateKeys.pkcs8(der, limits, c)
                Shape.PKCS1_PRIVATE -> PrivateKeys.pkcs1(der, limits)
                Shape.SEC1 -> PrivateKeys.sec1(der)
                Shape.DSA_PRIVATE -> PrivateKeys.openSslDsa(der, limits)
                else -> null
            }
            if (result == null) {
                problems += MALFORMED
                return
            }
            emitPrivate(result, loc)
        } finally {
            der.fill(0)
            count(c)
        }
    }

    private fun emitPrivate(result: PrivateKeyShape, loc: Location) {
        if (result.unsupported != null) problems += KEY_UNSUPPORTED
        val conf = capped(if (result.derivedSpkiSha256 != null) Confidence.HIGH else Confidence.MEDIUM)
        val symbol = "${loc.symbol} ${Redaction.privateKey(result.keyType, result.size)}"
        findings += PrivateKeyFound(loc.copy(symbol = symbol), origin.hint, usage, conf, analyzer, result.keyType, result.size, result.derivedSpkiSha256, result.curve)
    }

    private fun encrypted(loc: Location, keyType: String) {
        val symbol = "${loc.symbol} ${Redaction.privateKey(keyType, null)}, encrypted, contents not readable"
        findings += PrivateKeyFound(loc.copy(symbol = symbol), origin.hint, usage, capped(Confidence.MEDIUM), analyzer, keyType, null, null)
    }

    private fun keystore(k: KeystoreHit): InputFact {
        val loc = Location(shown, null, null)
        return if (k.possible) {
            InputFact(loc, null, Usage.CONFIG, Confidence.LOW, analyzer, POSSIBLE_KEYSTORE, "possible keystore (${k.type} header), contents not readable")
        } else {
            InputFact(loc, null, Usage.CONFIG, Confidence.HIGH, analyzer, KEYSTORE, "${k.type} keystore present, contents not readable")
        }
    }

    // --- helpers ---------------------------------------------------------------------------------------------------

    private fun counter(): WorkCounter = WorkCounter(ctx.budgets.asn1NodesPerObject)

    /** Adds the nodes one object used to the unit budget; throws BudgetExceeded once the unit is over it. */
    private fun count(c: WorkCounter) {
        if (c.used > 0) ctx.checkpoint(BudgetKind.ASN1_NODES, c.used)
    }

    /** A base64 PEM body holds at most `max-cert-bytes` of DER (any material object), plus line breaks and slack. */
    private fun maxPemChars(): Int = limits.maxCertBytes / BASE64_IN * BASE64_OUT * 2 + PEM_SLACK

    /** Longest encoded run worth decoding: hex of `max-cert-bytes` (base64 is shorter). */
    private fun maxEncodedChars(): Int = limits.maxCertBytes * 2 + BASE64_OUT

    public companion object {
        public const val KEYSTORE: String = "KEYSTORE"
        public const val POSSIBLE_KEYSTORE: String = "POSSIBLE_KEYSTORE"
        public const val KEY_UNSUPPORTED: String = "KEY-UNSUPPORTED"
        public const val TOO_LARGE: String = "MATERIAL-TOO-LARGE"
        public const val TOO_MANY: String = "MATERIAL-TOO-MANY"
        public const val PEM_MALFORMED: String = "PEM-MALFORMED"
        public val MALFORMED: String = WalkStatus.MALFORMED.code

        /** sinkApi of a certificate's signature algorithm. */
        public const val SINK_CERT: String = "x509-certificate"

        private const val KEY_SIZE = "keySize"
        private const val CURVE = "curve"
        private const val LONG_FORM = 0x80
        private const val BASE64_IN = 3
        private const val BASE64_OUT = 4
        private const val PEM_SLACK = 4096
        private const val HEX = 16
        private const val JWK = "JWK"

        /** As for a PKCS#1 public key ([Shapes]): a modulus shorter than 64 bytes is not taken for a key. */
        private const val MIN_MODULUS_BITS = 504
        private const val PRIVATE_SHARE = 4

        /** §5.5: base64/hex strings of at least 64 characters are material candidates (DEX, JS, ELF, resources). */
        public const val MIN_ENCODED_CHARS: Int = 64

        /** Smallest embedded DER object a binary scan reports (an Ed25519 SPKI is 44 bytes). */
        private const val MIN_DER_BYTES = 32

        /** PKCS#1 RSAPrivateKey has 9 fields (10 with otherPrimeInfos); no other candidate shape has more. */
        private const val MAX_CHILDREN = 10

        /** 8 base64 characters = 6 bytes: tag, length byte and up to 4 length bytes of a DER header. */
        private const val DER_HEAD_CHARS = 8
        private const val MAX_HEAD_LENGTH_BYTES = 3

        private val ENCODED_RUN = Regex("[A-Za-z0-9+/]{$MIN_ENCODED_CHARS,}={0,2}")

        /** §5.5 DEX string pool, DEX arrays, ELF and string resources: SPKI, PKCS#8, PKCS#1 RSA key or certificate. */
        public val CODE_SHAPES: Set<Shape> = setOf(Shape.CERT, Shape.SPKI, Shape.PKCS8, Shape.PKCS1_PRIVATE, Shape.RSA_PUBLIC)

        /** §5.5 JS and Hermes bundles: armour-less base64 SPKI / PKCS#8. */
        public val JS_SHAPES: Set<Shape> = setOf(Shape.SPKI, Shape.PKCS8)

        private fun b64(b: ByteArray): String = Base64.getEncoder().encodeToString(b)

        private val PEM_KINDS = mapOf(
            "CERTIFICATE" to PemKind.CERT,
            "X509 CERTIFICATE" to PemKind.CERT,
            "TRUSTED CERTIFICATE" to PemKind.CERT,
            "PUBLIC KEY" to PemKind.PUBLIC,
            "RSA PUBLIC KEY" to PemKind.RSA_PUBLIC,
            "PRIVATE KEY" to PemKind.PKCS8,
            "ENCRYPTED PRIVATE KEY" to PemKind.ENCRYPTED_PKCS8,
            "RSA PRIVATE KEY" to PemKind.RSA_PRIVATE,
            "EC PRIVATE KEY" to PemKind.EC_PRIVATE,
            "DSA PRIVATE KEY" to PemKind.DSA_PRIVATE,
        )

        /** Legacy OpenSSL encrypted PEM keys still name their type. */
        private val ENCRYPTED_TYPES = mapOf("RSA PRIVATE KEY" to "RSA", "EC PRIVATE KEY" to "EC", "DSA PRIVATE KEY" to "DSA")
    }
}

private enum class PemKind(val private: Boolean = false) {
    CERT,
    PUBLIC,
    RSA_PUBLIC,
    PKCS8(true),
    ENCRYPTED_PKCS8(true),
    RSA_PRIVATE(true),
    EC_PRIVATE(true),
    DSA_PRIVATE(true),
}
