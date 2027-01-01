package dev.cbomatic.analyzers.dex.sinks

import dev.cbomatic.analyzers.dex.CallSite
import dev.cbomatic.analyzers.dex.ConstantTracker
import dev.cbomatic.analyzers.dex.InvokeKind
import dev.cbomatic.analyzers.cert.bc
import dev.cbomatic.analyzers.material.Der
import dev.cbomatic.analyzers.material.PrivateKeys
import dev.cbomatic.analyzers.material.WalkStatus
import dev.cbomatic.analyzers.signing.KeyCheck
import dev.cbomatic.analyzers.signing.KeyLimits
import dev.cbomatic.analyzers.dex.sinks.SinkTable.BIG_INTEGER
import dev.cbomatic.analyzers.dex.sinks.SinkTable.BYTE_INPUT
import dev.cbomatic.analyzers.dex.sinks.SinkTable.CERT_FACTORY
import dev.cbomatic.analyzers.dex.sinks.SinkTable.CIPHER
import dev.cbomatic.analyzers.dex.sinks.SinkTable.DIGEST
import dev.cbomatic.analyzers.dex.sinks.SinkTable.EC_GEN_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.EC_PRIVATE_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.EC_PUBLIC_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.GCM_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.GET_INSTANCE
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KDF
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KEM
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KEM_DECAPSULATOR
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KEM_ENCAPSULATOR
import dev.cbomatic.analyzers.dex.sinks.SinkTable.IV_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KEYGEN
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KEYSTORE
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KEY_AGREEMENT
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KEY_FACTORY
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KGPS_BUILDER
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KPG
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KPGS_OLD_BUILDER
import dev.cbomatic.analyzers.dex.sinks.SinkTable.MAC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.OAEP_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.PBE_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.PKCS8_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.RSA_GEN_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.RSA_PRIVATE_CRT_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.RSA_PRIVATE_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.RSA_PUBLIC_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.SECRET_KEY_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.SECURE_RANDOM
import dev.cbomatic.analyzers.dex.sinks.SinkTable.SIGNATURE
import dev.cbomatic.analyzers.dex.sinks.SinkTable.SKF
import dev.cbomatic.analyzers.dex.sinks.SinkTable.SSL_CONTEXT
import dev.cbomatic.analyzers.dex.sinks.SinkTable.SSL_ENGINE
import dev.cbomatic.analyzers.dex.sinks.SinkTable.SSL_PARAMETERS
import dev.cbomatic.analyzers.dex.sinks.SinkTable.SSL_SERVER_SOCKET
import dev.cbomatic.analyzers.dex.sinks.SinkTable.SSL_SOCKET
import dev.cbomatic.analyzers.dex.sinks.SinkTable.TINK_TEMPLATES
import dev.cbomatic.analyzers.dex.sinks.SinkTable.X509_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.simpleName
import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.AndroidDefaults
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.BudgetExceeded
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.KeyTemplateFound
import dev.cbomatic.api.KeyTemplateProps
import dev.cbomatic.api.Limits
import dev.cbomatic.api.Location
import dev.cbomatic.api.ModelOrder
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.PrivateKeyFound
import dev.cbomatic.api.ProtocolConfigFound
import dev.cbomatic.api.Purpose
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.SecretKeyFound
import dev.cbomatic.api.TlsGroups
import dev.cbomatic.api.Usage
import dev.cbomatic.api.WorkCounter
import java.math.BigInteger
import java.util.Base64
import java.util.Locale
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo

/**
 * Turns [CallSite]s into [RawFinding]s for every v0.1 sink (§5.1.4), with follow-up calls on the same object in the
 * same method (§5.1.2), Android defaults (§5.1.5, M0-09) and synthetic-code attribution. Works on the IR only.
 * SECRET arguments reach a finding only through [Args.secret] (shape) or as a SHA-256 of a HIGH-entropy key (§5.5).
 */
public class SinkRules(
    private val defaults: AndroidDefaults,
    private val attribution: Attribution = Attribution.NONE,
    /** `CALLED`; `CAPABILITY` for DEX outside the ART chain (§5.1.2, §5.1.3). */
    private val usage: Usage = Usage.CALLED,
    /** The §4.7 limits for constant keys; without them an encoded key is not read. */
    private val keys: KeyReading? = null,
    /** Told when a key spec holds a constant modulus above the limit, or too long to be read (F02k). */
    private val onOverLimit: () -> Unit = {},
    /** The superclasses of a class, as far as its DEX file defines them (F02l). */
    private val superclassChain: (String) -> List<String> = { emptyList() },
    /** Told, in plain words, where the code sets more than one key size or curve and which values (C17). */
    private val onUncertain: (Uncertain) -> Unit = {},
) {

    /** What reading an encoded key needs: the §4.7 [limits] and the ASN.1 node budget of one object. */
    public data class KeyReading(val limits: Limits, val asn1Nodes: Long)

    /** The largest modulus that is listed. */
    private val maxRsaBits = keys?.limits?.maxRsaModulusBits ?: MAX_RSA_BITS

    /** [what] the code sets at [place]; [mayBeWeak] when an RSA size below 2048 is possible and no size is shown. */
    public data class Uncertain(val mayBeWeak: Boolean, val what: String, val place: String)

    /** The RSA sizes one or more calls can set: the readable ones, and whether one of them is unreadable. */
    private class Sizes(val bits: java.util.SortedSet<Int>, val unknown: Boolean) {
        /** More than one possibility, at least one of them readable. */
        val isList: Boolean get() = bits.isNotEmpty() && bits.size + (if (unknown) 1 else 0) > 1

        /** Ascending, `unknown` last; a very long list keeps its smallest and largest, so no rule changes its answer. */
        fun values(): List<String> = ends(bits).map { it.toString() } + listOfNotNull(UNKNOWN_SIZE.takeIf { unknown })
    }

    /** What one `initialize` / `init` call sets; [said] has one value per thing it may set, for the note. */
    private class Setting(val params: Map<String, ArgValue>, val sizes: Sizes, val said: List<ArgValue?>)

    public fun findings(sites: List<CallSite>): List<RawFinding> {
        val out = mutableListOf<RawFinding>()
        sites.groupBy { it.location.file to it.location.symbol }.values.forEach { method -> out += Method(method).findings() }
        // Two findings moved to the same creating site are one occurrence (TRI01-1).
        return out.flatMap { relocate(it) }.distinct().sortedWith(ORDER)
    }

    /** One method's call sites, indexed for the follow-up links. */
    private inner class Method(sites: List<CallSite>) {
        private val sites = sites.sortedBy { it.instructionIndex }
        private val at = this.sites.associateBy { it.instructionIndex }
        private val consumed = mutableSetOf<Int>()
        private val out = mutableListOf<RawFinding>()

        /** "RSA" or "EC", when a `KeyFactory.getInstance` of this method already gives it without a size (F02l). */
        private val unsizedFactories = mutableSetOf<String>()

        private fun isFluent(s: CallSite) = s.kind != InvokeKind.STATIC && s.descriptor.substringAfter(')') == s.ownerType

        /** The object a link points at, through fluent setters (`builder.setX(..)` returns the builder). */
        private fun root(index: Int?, depth: Int = 0): Int? {
            if (index == null || depth > MAX_CHAIN) return index
            val s = at[index] ?: return index
            return if (isFluent(s)) root(s.argOrigins.firstOrNull(), depth + 1) ?: index else index
        }

        private fun receiver(s: CallSite): Int? = if (s.kind == InvokeKind.STATIC) null else root(s.argOrigins.firstOrNull())

        /** Calls whose receiver is the object made at [index]. */
        private fun callsOn(index: Int): List<CallSite> = byReceiver[index].orEmpty().filter { it.instructionIndex != index }

        // Built once per method: a method with n builders on one generator asks for them n times (F02g).
        private val byReceiver: Map<Int?, List<CallSite>> by lazy { this.sites.groupBy { receiver(it) } }

        // Objects given to a method that is not the platform's own. Built once per method (F02h).
        private val handedOn: Set<Int> by lazy {
            this.sites.filter { s -> PLATFORM.none { s.ownerType.startsWith(it) } }.flatMap { s ->
                s.argOrigins.drop(if (s.kind == InvokeKind.STATIC) 0 else 1).mapNotNull { root(it) }
            }.toSet()
        }

        /** The first `initialize` / `init` call that may get the spec made by a `build()`, by the index of that `build()`. */
        private val initOfSpec: Map<Int, CallSite> by lazy {
            val first = mutableMapOf<Int, CallSite>()
            for (g in this.sites) if (isInit(g)) specsOf(g).first.forEach { first.putIfAbsent(it.instructionIndex, g) }
            first
        }

        /** [curvesDiffer] per generator. */
        private val differing = mutableMapOf<Int, Boolean>()

        private fun isInit(s: CallSite) = s.methodName == "initialize" || s.methodName == "init"

        /** The call that made argument [pos] of [s]. */
        private fun made(s: CallSite, pos: Int): CallSite? = root(s.argOrigins.getOrNull(pos))?.let { at[it] }

        private fun arg(s: CallSite, pos: Int): ArgValue = s.resolvedArgs.getOrElse(pos) { ArgValue.Runtime }

        private fun params(s: CallSite): List<String> = PARAM_TYPE.findAll(s.descriptor.substringAfter('(').substringBefore(')')).map { it.value }.toList()

        /** Position in [CallSite.resolvedArgs] of parameter [p] (the receiver is position 0 for instance calls). */
        private fun pos(s: CallSite, p: Int) = if (s.kind == InvokeKind.STATIC) p else p + 1

        private fun isCall(s: CallSite?, owner: String, name: String) = s != null && s.ownerType == owner && s.methodName == name

        /** Every key spec call [f] may get as its first parameter, on any path (F02g); true = also one that is not known. */
        private fun specsOf(f: CallSite): Pair<List<CallSite>, Boolean> {
            val set = f.firstParam ?: return listOfNotNull(made(f, 1)).let { it to it.isEmpty() }
            // A `null`, or any other number, is no spec.
            return set.calls.mapNotNull { at[it] } to (set.open || set.ints.isNotEmpty() || set.calls.isEmpty())
        }

        /**
         * The RSA sizes the int parameter of [f] may have. Where the tracker cannot tell, the numbers of [KeySpecPass]
         * are kept, and `Runtime` next to them for anything else.
         */
        private fun intValues(f: CallSite): List<ArgValue> {
            val own = arg(f, 1)
            val set = f.firstParam
            if (own != ArgValue.Runtime || set == null) return listOf(own)
            val numbers = set.ints.filter { it > 0 }.map { ArgValue.Const(it.toString()) }
            if (numbers.isEmpty()) return listOf(own)
            return numbers + listOfNotNull(ArgValue.Runtime.takeIf { set.open || set.calls.isNotEmpty() || set.ints.any { it <= 0 } })
        }

        fun findings(): List<RawFinding> {
            for (s in sites) {
                when {
                    s.methodName == "getInstance" && s.kind == InvokeKind.STATIC && s.ownerType in GET_INSTANCE -> getInstance(s)
                    s.methodName == "getInstance" && s.kind == InvokeKind.STATIC && s.ownerType == SSL_CONTEXT -> sslContext(s)
                    isCall(s, KGPS_BUILDER, "<init>") -> keyTemplate(s)
                    isCall(s, KPGS_OLD_BUILDER, "<init>") -> oldKeyTemplate(s)
                    isCall(s, TINK_TEMPLATES, "get") -> add(s, "Tink.KeyTemplates.get", arg(s, 0), null)
                    s.ownerType in TLS_OWNERS && s.methodName in PROTOCOL_SETTERS -> protocols(s)
                    isCall(s, SSL_PARAMETERS, "setNamedGroups") -> namedGroups(s)
                    isCall(s, CERT_FACTORY, "generateCertificate") -> certificate(s)
                }
            }
            // Second pass: objects no follow-up link consumed get their own findings.
            for (s in sites) {
                if (s.instructionIndex in consumed) continue
                when {
                    isCall(s, SECRET_KEY_SPEC, "<init>") -> secretKeySpec(s)
                    s.methodName == "<init>" && s.ownerType in RSA_SPECS -> rsaSpec(s)
                    s.methodName == "<init>" && s.ownerType in EC_SPECS -> unsizedSpec(s, "EC")
                    isCall(s, GCM_SPEC, "<init>") -> gcmAlone(s)
                    isCall(s, PBE_SPEC, "<init>") -> add(s, "PBEKeySpec", ArgValue.Runtime, null, mutableMapOf<String, ArgValue>().also { pbe(s, it) }, pbeFlags(s))
                    isCall(s, X509_SPEC, "<init>") || isCall(s, PKCS8_SPEC, "<init>") ->
                        add(s, "${simpleName(s.ownerType)}.<init>", ArgValue.Runtime, null, sortedMapOf("material" to material(s)), confidence = materialConfidence(s))
                    // `new SecureRandom(seed)` takes no algorithm: the platform default (zoo case 035, FIX04).
                    isCall(s, SECURE_RANDOM, "<init>") && params(s).firstOrNull() == "[B" -> seed(s, "SecureRandom.<init>", arg(s, 1), "[B", ArgValue.Const(PLATFORM_DEFAULT))
                    isCall(s, SECURE_RANDOM, "setSeed") && Args.isConstant(arg(s, 1)) -> seed(s, "SecureRandom.setSeed", arg(s, 1), params(s).first())
                    isCall(s, KEYSTORE, "load") && params(s).getOrNull(1) == "[C" && Args.isConstant(arg(s, 2)) && !nullStream(s) ->
                        add(s, "KeyStore.load", ArgValue.Runtime, null, sortedMapOf("password" to Args.secret(arg(s, 2), "[C")!!))
                }
            }
            return out
        }

        private fun add(
            s: CallSite,
            api: String,
            alg: ArgValue,
            provider: ArgValue?,
            params: Map<String, ArgValue> = emptyMap(),
            flags: Set<AlgFlag> = emptySet(),
            purpose: Purpose? = null,
            confidence: Confidence = Args.confidence(alg),
        ) {
            out += AlgorithmUse(s.location, null, usage, confidence, ANALYZER, api, alg, provider, params.toSortedMap(), flags.sorted(), purpose)
        }

        // ---- constant RSA keys (F02c) -----------------------------------------------------------------------------

        // One per `new BigInteger(..)` call (F02h): many specs may share one.
        private val moduli = mutableMapOf<Int, Sizes>()

        /** The bits of the modulus a `new BigInteger(..)` call makes; unknown unless it is a readable RSA modulus. */
        private fun modulus(number: CallSite): Sizes = moduli.getOrPut(number.instructionIndex) {
            val none = Sizes(sortedSetOf(), true)
            if (!isCall(number, BIG_INTEGER, "<init>")) return@getOrPut none
            val types = params(number)
            val bits = when (types) {
                listOf(STRING), listOf(STRING, "I") -> {
                    val radix = if (types.size == 1) DECIMAL else Args.int(arg(number, 2))
                    readable(arg(number, 1)).map { modulusOfText(it, radix) }
                }
                listOf("[B") -> readable(arg(number, 1)).map { modulusOfBytes(it, false) }
                listOf("I", "[B") -> if (Args.int(arg(number, 1)) == 1) readable(arg(number, 2)).map { modulusOfBytes(it, true) } else emptyList()
                else -> emptyList()
            }
            // The number is the last parameter that is no `int`.
            if (bits.isEmpty() && number.argSources.getOrNull(types.indexOfFirst { it != "I" } + 1) == ConstantTracker.TOO_LONG) onOverLimit()
            Sizes(bits.filterNotNull().toSortedSet(), bits.isEmpty() || null in bits)
        }

        private fun modulusOfText(text: String, radix: Int?): Int? {
            // The tracker keeps no longer constant; this bounds the conversion all the same.
            if (radix != DECIMAL && radix != HEX || text.length > MAX_ENCODED) return null
            return rsaBits(text.toBigIntegerOrNull(radix))
        }

        /** [hex] as `BigInteger(byte[])` reads it (two's complement), or as a positive magnitude. */
        private fun modulusOfBytes(hex: String, positive: Boolean): Int? {
            if (hex.length > 2 * MAX_ENCODED) return null
            val bytes = Args.hexBytes(hex)?.takeIf { it.isNotEmpty() } ?: return null
            return rsaBits(if (positive) BigInteger(1, bytes) else BigInteger(bytes))
        }

        /** The size of [n] if it has the form of an RSA modulus: positive, odd and within the limits. */
        private fun rsaBits(n: BigInteger?): Int? {
            if (n == null || n.signum() <= 0 || !n.testBit(0)) return null
            val bits = n.bitLength()
            if (bits > maxRsaBits) onOverLimit()
            return bits.takeIf { it in MIN_MODULUS_BITS..maxRsaBits }
        }

        /** The sizes the modulus of one `RSAPublicKeySpec` / `RSAPrivateKeySpec` may have, on any path. */
        private fun specModulus(spec: CallSite): Sizes {
            val (numbers, open) = specsOf(spec)
            return union(numbers.map(::modulus) + listOfNotNull(Sizes(sortedSetOf(), true).takeIf { open }))
        }

        /**
         * A key spec with a constant modulus is a key of that size. A private one whose exponent is also a constant is
         * a shipped private key, unless that constant is as small as a public exponent (F02k); only the size of a key is
         * kept, no number of it (§5.5). Without a readable modulus the class still says RSA (F02l).
         */
        private fun rsaSpec(s: CallSite) {
            val sizes = specModulus(s)
            if (sizes.bits.isEmpty()) return unsizedSpec(s, "RSA")
            val single = sizes.bits.singleOrNull()?.takeIf { !sizes.unknown }
            // The private exponent: the second parameter, in the CRT spec the third.
            val private = when (s.ownerType) {
                RSA_PRIVATE_SPEC -> 2
                RSA_PRIVATE_CRT_SPEC -> 3
                else -> null
            }
            val shipped = private != null && made(s, private)?.let { d ->
                isCall(d, BIG_INTEGER, "<init>") &&
                    (1..params(d).size).all { Args.isConstant(arg(d, it)) || d.argSources.getOrNull(it) == ConstantTracker.TOO_LONG } && !publicExponent(d)
            } == true
            if (shipped) out += PrivateKeyFound(s.location, null, usage, Confidence.HIGH, ANALYZER, "RSA", single, null)
            if (shipped && single != null) return
            val p = if (single != null) "keySize" to single.toString() else "keySizes" to sizes.values().joinToString(",")
            add(s, "${simpleName(s.ownerType)}.<init>", ArgValue.Const("RSA"), null, mapOf(p.first to ArgValue.Const(p.second)), confidence = Confidence.HIGH)
        }

        /** A key spec whose class proves the algorithm and nothing more (F02l): a row without a size. */
        private fun unsizedSpec(s: CallSite, algorithm: String) {
            if (algorithm in unsizedFactories || providerConverter) return
            add(s, "${simpleName(s.ownerType)}.<init>", ArgValue.Const(algorithm), null, confidence = Confidence.HIGH)
        }

        /**
         * A provider that converts a key it was given (F02l): the class extends `KeyFactorySpi`, or its superclass chain
         * leaves this DEX file and the method has the name and parameters of a `KeyFactorySpi` method.
         */
        private val providerConverter: Boolean by lazy {
            val symbol = sites.first().location.symbol.orEmpty()
            val chain = superclassChain(symbol.substringBefore("->"))
            KEY_FACTORY_SPI in chain ||
                chain.lastOrNull().let { it != null && it != OBJECT } && symbol.substringAfter("->").substringBefore(')') + ")" in SPI_METHODS
        }

        /**
         * Every value the `new BigInteger(..)` call may have is as small as a public exponent, such as 65537. Code that
         * puts one into a private key spec does not ship a private key with it.
         */
        private fun publicExponent(number: CallSite): Boolean {
            val types = params(number)
            val values = when (types) {
                listOf(STRING), listOf(STRING, "I") -> {
                    val radix = if (types.size == 1) DECIMAL else Args.int(arg(number, 2))
                    readable(arg(number, 1)).map { text ->
                        text.takeIf { radix != null && radix in Character.MIN_RADIX..Character.MAX_RADIX && it.length <= MAX_ENCODED }?.toBigIntegerOrNull(radix!!)
                    }
                }
                listOf("[B"), listOf("I", "[B") -> readable(arg(number, types.size)).map { hex -> Args.hexBytes(hex)?.takeIf { it.isNotEmpty() }?.let { BigInteger(1, it) } }
                else -> emptyList()
            }
            val largest = BigInteger.valueOf(keys?.limits?.maxRsaPublicExponent ?: MAX_PUBLIC_EXPONENT)
            return values.isNotEmpty() && values.all { it != null && it <= largest }
        }

        // Once per call that makes a key (F02h): many inits may use one key.
        private val keyBits = mutableMapOf<Int, Sizes>()

        private val unknownSize = Sizes(sortedSetOf(), true)

        /** The RSA sizes of the key or key spec that [maker] makes; unknown unless the app file holds the key. */
        private fun sizeOfKey(maker: CallSite): Sizes = keyBits.getOrPut(maker.instructionIndex) {
            // Stops a chain that leads back to itself.
            keyBits[maker.instructionIndex] = unknownSize
            when {
                maker.methodName == "<init>" && maker.ownerType in RSA_SPECS -> specModulus(maker)
                isCall(maker, X509_SPEC, "<init>") -> encodedSize(maker, private = false)
                isCall(maker, PKCS8_SPEC, "<init>") -> encodedSize(maker, private = true)
                isCall(maker, KEY_FACTORY, "generatePublic") || isCall(maker, KEY_FACTORY, "generatePrivate") -> {
                    val (specs, open) = specsOf(maker)
                    union(specs.map { if (it.methodName == "<init>") sizeOfKey(it) else unknownSize } + listOfNotNull(unknownSize.takeIf { open }))
                }
                else -> unknownSize
            }
        }

        // Decoded once per decoder call and per constant, however many specs read it (F02h).
        private val decoded = mutableMapOf<Pair<Int, Boolean>, Sizes>()
        private val constantBytes = mutableMapOf<Pair<String, Boolean>, Sizes>()

        /** The sizes of the constant bytes of an `X509EncodedKeySpec` / `PKCS8EncodedKeySpec`: given as such, or in Base64. */
        private fun encodedSize(spec: CallSite, private: Boolean): Sizes {
            val own = readable(arg(spec, 1))
            if (own.isNotEmpty()) {
                return union(own.map { hex ->
                    constantBytes.getOrPut(hex to private) {
                        one(hex.takeIf { it.length <= MAX_ENCODED }?.let { Args.hexBytes(it) }?.let { rsaSize(it, private) })
                    }
                })
            }
            val (decoders, open) = specsOf(spec)
            val sizes = decoders.map { decodedSize(it, private) } + listOfNotNull(unknownSize.takeIf { open })
            return if (sizes.isEmpty()) unknownSize else union(sizes)
        }

        private fun one(bits: Int?): Sizes = if (bits == null) unknownSize else Sizes(sortedSetOf(bits), false)

        private fun decodedSize(d: CallSite, private: Boolean): Sizes = decoded.getOrPut(d.instructionIndex to private) {
            val texts = if (d.ownerType in SinkTable.DECODERS && d.methodName == "decode") readable(arg(d, pos(d, 0))) else emptyList()
            if (texts.isEmpty()) unknownSize else union(texts.map { text -> one(decode(text)?.let { rsaSize(it, private) }) })
        }

        private fun decode(text: String): ByteArray? {
            if (text.length > MAX_ENCODED) return null
            val decoder = if (text.any { it == '-' || it == '_' }) Base64.getUrlDecoder() else Base64.getMimeDecoder()
            return try {
                decoder.decode(text.trim())
            } catch (_: IllegalArgumentException) {
                null
            }
        }

        /** The size of an encoded RSA key within the limits, or null. A private encoding is cleared after reading. */
        private fun rsaSize(der: ByteArray, private: Boolean): Int? {
            val read = keys ?: return null
            val bits = if (!private) {
                (KeyLimits.checkSpki(der, read.limits, read.asn1Nodes) as? KeyCheck.Ok)?.takeIf { it.algorithm == "RSA" }?.size
            } else {
                val nodes = WorkCounter(read.asn1Nodes)
                val shape = try {
                    // The algorithm first: the public key of a DSA or EC key takes long to derive, and is not needed.
                    if (Der.walk(der, nodes) == WalkStatus.OK && isRsaPrivate(der)) PrivateKeys.pkcs8(der, read.limits, nodes) else null
                } catch (_: BudgetExceeded) {
                    null
                } finally {
                    der.fill(0)
                }
                shape?.takeIf { it.keyType == "RSA" && it.unsupported == null }?.size
            }
            return bits?.takeIf { it in MIN_MODULUS_BITS..maxRsaBits }
        }

        private fun isRsaPrivate(der: ByteArray): Boolean =
            bc { PrivateKeyInfo.getInstance(ASN1Primitive.fromByteArray(der)) }?.privateKeyAlgorithm?.algorithm.let {
                it == PKCSObjectIdentifiers.rsaEncryption || it == PKCSObjectIdentifiers.id_RSASSA_PSS
            }

        /** The sizes of the key that [f] gets as its parameter [p]; a key from anywhere else is unknown. */
        private fun usedKey(f: CallSite): Sizes {
            val set = f.firstParam ?: return unknownSize
            val made = set.calls.mapNotNull { at[it] }.map(::sizeOfKey)
            val open = set.open || set.ints.isNotEmpty() || set.calls.isEmpty()
            return union(made + listOfNotNull(unknownSize.takeIf { open }))
        }

        private fun getInstance(g: CallSite) {
            val alg = arg(g, 0)
            // `KDF.getInstance` may take parameters between the algorithm and the provider.
            val types = params(g)
            val at = if (g.ownerType == KDF && types.getOrNull(1) == KDF_PARAMETERS) 2 else 1
            val provider = when (types.getOrNull(at)) {
                STRING -> arg(g, at)
                null -> null
                else -> ArgValue.Runtime
            }
            val p = sortedMapOf<String, ArgValue>()
            val flags = mutableSetOf<AlgFlag>()
            val functions = sortedSetOf<String>()
            var purpose: Purpose? = null
            var deviceInput = false
            var textInput = false
            // One entry per call that gives this cipher or signature a key (F02c).
            val used = mutableListOf<Sizes>()
            // One entry per `initialize` / `init` call: what that call alone would set.
            val generations = mutableListOf<Setting>()
            val algName = Args.text(alg)
            for (f in callsOn(g.instructionIndex)) {
                val ps = params(f)
                when (g.ownerType) {
                    CIPHER -> when (f.methodName) {
                        "init" -> {
                            cipherInit(f, ps, p, flags, functions)
                            if (ps.size >= 2) used += usedKey(f)
                        }
                        // What a raw RSA cipher encrypts is proven to be a text (F02a).
                        "doFinal", "update" -> if (ps.firstOrNull() == "[B" && f.argSources.getOrNull(1) == ConstantTracker.TEXT_BYTES) textInput = true
                    }
                    SIGNATURE -> when (f.methodName) {
                        "initSign", "initVerify" -> {
                            functions += if (f.methodName == "initSign") "sign" else "verify"
                            used += usedKey(f)
                        }
                    }
                    KPG -> when (f.methodName) {
                        "initialize" -> generations += generatorInit(f, ps, algName)
                        "generateKeyPair", "genKeyPair" -> functions += "keygen"
                    }
                    KEYGEN -> when (f.methodName) {
                        "init" -> generations += generatorInit(f, ps, algName)
                        "generateKey" -> functions += "keygen"
                    }
                    MAC -> if (f.methodName == "init" || f.methodName == "doFinal") functions += "tag"
                    KEY_AGREEMENT -> if (f.methodName == "generateSecret") functions += "keyderive"
                    KDF -> if (f.methodName == "deriveKey" || f.methodName == "deriveData") functions += "keyderive"
                    // Only a call on the object that does the work says what the code does with the key.
                    KEM -> when (f.methodName) {
                        "newEncapsulator" -> if (callsOn(f.instructionIndex).any { isCall(it, KEM_ENCAPSULATOR, "encapsulate") }) functions += "encapsulate"
                        "newDecapsulator" -> if (callsOn(f.instructionIndex).any { isCall(it, KEM_DECAPSULATOR, "decapsulate") }) functions += "decapsulate"
                    }
                    DIGEST -> if (f.methodName == "digest" || f.methodName == "update") {
                        functions += "digest"
                        if (digestAsKdf(f, p, flags)) purpose = Purpose.KEY_DERIVATION
                        purpose = strongest(purpose, digestFlow(f))
                        if (f.argSources.getOrNull(1) == ConstantTracker.DEVICE_ID) deviceInput = true
                    }
                    SKF -> if (f.methodName == "generateSecret") made(f, 1)?.takeIf { isCall(it, PBE_SPEC, "<init>") }?.let { pbeSpec ->
                        consumed += pbeSpec.instructionIndex
                        pbe(pbeSpec, p)
                        flags += pbeFlags(pbeSpec)
                    }
                    KEY_FACTORY -> if (f.methodName == "generatePublic" || f.methodName == "generatePrivate") made(f, 1)
                        ?.takeIf { isCall(it, X509_SPEC, "<init>") || isCall(it, PKCS8_SPEC, "<init>") }?.let { spec ->
                            consumed += spec.instructionIndex
                            p["material"] = material(spec)
                        }
                    KEYSTORE -> if (f.methodName == "load" && ps.getOrNull(1) == "[C") {
                        consumed += f.instructionIndex
                        if (!nullStream(f)) Args.secret(arg(f, 2), "[C")?.takeIf { it !is ArgValue.Runtime }?.let { p["password"] = it }
                    }
                    SECURE_RANDOM -> if (f.methodName == "setSeed") {
                        consumed += f.instructionIndex
                        seedInto(arg(f, 1), ps.first(), p, flags)
                    }
                }
            }
            oneSetting(generations, algName, p, g.location)
            // The other method may set the cipher up again (F02c): what it then does, and with which key, is not known.
            if (g.ownerType == CIPHER && g.instructionIndex in handedOn) {
                p["modeUnknown"] = ArgValue.Const("true")
                if (used.isNotEmpty()) used += unknownSize
            }
            // Every possible name is RSA: a size must not land on a name that may be AES.
            val names = possibleNames(alg)
            val rsaUse = names.isNotEmpty() &&
                (g.ownerType == CIPHER && names.all { it.startsWith("RSA") } || g.ownerType == SIGNATURE && names.all { "RSA" in it })
            if (rsaUse) {
                val sizes = union(used)
                if (sizes.isList) {
                    p["keySizes"] = ArgValue.Const(sizes.values().joinToString(","))
                } else if (!sizes.unknown) {
                    sizes.bits.singleOrNull()?.let { p["keySize"] = ArgValue.Const(it.toString()) }
                }
            }
            if (g.ownerType == KEY_FACTORY) keyFactory(g, names, p)
            // Appendix C step 5: a device identifier hashed into a key.
            if (purpose == Purpose.KEY_DERIVATION && deviceInput) flags += AlgFlag.KDF_INPUT_DEVICE_ID
            if (g.ownerType == DIGEST && purpose == null) purpose = Purpose.UNKNOWN
            if (functions.isNotEmpty()) p["functions"] = ArgValue.Const(functions.joinToString(","))
            // Only the RSA rules read these three (F02a).
            val rsa = g.ownerType == CIPHER && possibleNames(alg).any { it.startsWith("RSA") }
            if (rsa && textInput) p["textInput"] = ArgValue.Const("true")
            if (!rsa) {
                p.remove("privateKey")
                p.remove("modeUnknown")
            }
            if (g.ownerType == CIPHER && algName != null) cipherDefaults(algName, p, flags)
            if (g.ownerType == CIPHER && g.keyBits != null && keyLengthIsAesSize(alg)) p["keySize"] = ArgValue.Const(g.keyBits.toString())
            add(g, "${simpleName(g.ownerType)}.getInstance", alg, provider, p, flags, purpose)
        }

        /**
         * A factory with only RSA names has the size of its keys if every call on it makes a key of the same proven size
         * and no other code gets the factory (F02l). Never a list of sizes: otherwise the factory has no size.
         */
        private fun keyFactory(g: CallSite, names: List<String>, p: MutableMap<String, ArgValue>) {
            val calls = callsOn(g.instructionIndex)
            if (names.isNotEmpty() && names.all { it.startsWith("RSA") } && g.instructionIndex !in handedOn &&
                calls.isNotEmpty() && calls.all { it.methodName == "generatePublic" || it.methodName == "generatePrivate" }
            ) {
                val sizes = union(calls.map(::usedKey))
                if (!sizes.unknown) sizes.bits.singleOrNull()?.let { p["keySize"] = ArgValue.Const(it.toString()) }
            }
            if ("keySize" !in p && names.isNotEmpty()) {
                listOf("RSA", "EC").filter { a -> names.all { it.startsWith(a) } }.forEach { unsizedFactories += it }
            }
        }

        /**
         * `KeyStore.load(null, password)` makes an empty store in memory: no file is opened, so a constant password
         * protects nothing (TRI01-6). A stream that is not known to be null counts as a real one.
         */
        private fun nullStream(load: CallSite): Boolean = load.argSources.getOrNull(1) == ConstantTracker.NULL_REF

        /** `Cipher.init(mode, key[, spec | params][, random])`: observed function, IV and GCM tag. */
        private fun cipherInit(f: CallSite, ps: List<String>, p: MutableMap<String, ArgValue>, flags: MutableSet<AlgFlag>, functions: MutableSet<String>) {
            // The declared type of the key argument (F02a): the `Certificate` form takes its public key.
            val role = if (ps.getOrNull(1) == CERTIFICATE) ConstantTracker.PUBLIC_KEY else f.argSources.getOrNull(2)
            if (role == ConstantTracker.PRIVATE_KEY) p["privateKey"] = ArgValue.Const("true")
            val mode = Args.int(arg(f, 1))?.let { CIPHER_MODES[it] }
            if (mode == null) p["modeUnknown"] = ArgValue.Const("true")
            mode?.let { named ->
                // Encrypting with a private key signs; decrypting with a public key verifies.
                functions += when {
                    named == "encrypt" && role == ConstantTracker.PRIVATE_KEY -> "sign"
                    named == "decrypt" && role == ConstantTracker.PUBLIC_KEY -> "verify"
                    else -> named
                }
            }
            val key = made(f, 2)?.takeIf { isCall(it, SECRET_KEY_SPEC, "<init>") }
            var iv: ArgValue? = null
            for (i in 2 until ps.size) {
                val spec = made(f, i + 1) ?: continue
                when {
                    isCall(spec, GCM_SPEC, "<init>") -> {
                        consumed += spec.instructionIndex
                        iv = gcm(spec, p, flags)
                    }
                    isCall(spec, IV_SPEC, "<init>") -> {
                        consumed += spec.instructionIndex
                        iv = arg(spec, 1)
                        if (Args.isConstant(iv)) flags += AlgFlag.CONST_IV
                    }
                    isCall(spec, OAEP_SPEC, "<init>") -> {
                        // v0.1: an OAEPParameterSpec is not tracked; its digests are runtime (§5.1.4).
                        p["digest"] = ArgValue.Runtime
                        p["mgfDigest"] = ArgValue.Runtime
                    }
                }
            }
            val ivText = Args.text(iv)
            if (ivText != null && key != null && ivText == Args.text(arg(key, 1))) flags += AlgFlag.IV_EQUALS_KEY
        }

        /** True when every possible transformation is AES in a mode that takes one AES key (XTS and SIV take a double-length key). */
        private fun keyLengthIsAesSize(alg: ArgValue): Boolean {
            val names = when (alg) {
                is ArgValue.Const -> listOf(alg.v)
                is ArgValue.Possible -> alg.values.map { it.v }
                else -> return false
            }.map { it.trim().uppercase(Locale.ROOT) }
            return names.isNotEmpty() && names.all { AES_NAME.containsMatchIn(it) && it.split('/').getOrNull(1) !in DOUBLE_KEY_MODES }
        }

        /** `GCMParameterSpec(tLen, iv)`: tag length and constant IV; returns the IV argument. */
        private fun gcm(spec: CallSite, p: MutableMap<String, ArgValue>, flags: MutableSet<AlgFlag>): ArgValue {
            p["tagLen"] = arg(spec, 1)
            val iv = arg(spec, 2)
            if (Args.isConstant(iv)) flags += AlgFlag.CONST_IV
            return iv
        }

        /**
         * A `GCMParameterSpec` no `Cipher.init` here consumed (TRI01-3): the mode GCM, with `cipher=AES` when an AES key
         * or AES name is in the same method (the normaliser then makes it AES-GCM), else the cipher stays unknown.
         */
        private fun gcmAlone(s: CallSite) {
            val p = mutableMapOf<String, ArgValue>()
            gcm(s, p, mutableSetOf())
            if (aesInMethod) p["cipher"] = ArgValue.Const("AES")
            add(s, "GCMParameterSpec", ArgValue.Const("GCM"), null, p)
        }

        /** An AES name on a `SecretKeySpec`, `Cipher.getInstance` or `KeyGenerator.getInstance` of this method. */
        private val aesInMethod: Boolean by lazy {
            this.sites.any { k ->
                val name = when {
                    isCall(k, SECRET_KEY_SPEC, "<init>") -> Args.text(arg(k, params(k).size))
                    k.methodName == "getInstance" && k.kind == InvokeKind.STATIC && (k.ownerType == CIPHER || k.ownerType == KEYGEN) -> Args.text(arg(k, 0))
                    else -> null
                }
                name != null && AES_NAME.containsMatchIn(name.trim().uppercase(Locale.ROOT))
            }
        }

        /**
         * The key size and curve of all `initialize` / `init` calls on one generator (C17). Branches are not followed, so
         * any call may be the one that runs: calls that differ, or one without a readable value, give `Runtime`. For RSA
         * every size the calls can set is kept (F02a): more than one gives the list `keySizes` and no `keySize`.
         */
        private fun oneSetting(calls: List<Setting>, alg: String?, p: MutableMap<String, ArgValue>, loc: Location) {
            val params = calls.map { it.params }
            val sizes = params.map { it["keySize"] }
            if (isRsa(alg) && calls.isNotEmpty()) {
                val all = union(calls.map { it.sizes })
                if (all.isList) p["keySizes"] = ArgValue.Const(all.values().joinToString(",")) else p["keySize"] = all.bits.singleOrNull()?.takeIf { !all.unknown }
                    ?.let { ArgValue.Const(it.toString()) } ?: ArgValue.Runtime
            } else {
                oneValue(sizes)?.let { p["keySize"] = it }
            }
            oneValue(params.map { it["curve"] })?.let { p["curve"] = it }
            dropUnseenSize(p, params)
            uncertain(calls.flatMap { it.said }, alg, loc, settled = p["keySize"])
            // The source is known only for a determined size or curve that every call got the same way.
            if (determined(p)) params.map { it["keySizeSource"] }.distinct().singleOrNull()?.let { p["keySizeSource"] = it }
        }

        private fun argOf(values: List<String>): ArgValue? = when (values.size) {
            0 -> null
            1 -> ArgValue.Const(values[0])
            else -> ArgValue.Possible(values.map { ArgValue.Const(it) }.sortedWith(ModelOrder.const))
        }

        private fun isRsa(alg: String?): Boolean = alg?.uppercase(Locale.ROOT)?.startsWith("RSA") == true

        private fun possibleNames(alg: ArgValue): List<String> = when (alg) {
            is ArgValue.Const -> listOf(alg.v)
            is ArgValue.Possible -> alg.values.map { it.v }
            else -> emptyList()
        }.map { it.trim().uppercase(Locale.ROOT) }

        /** The sizes of one value: a value that is no positive number is unreadable. */
        private fun sizesOf(v: ArgValue?): Sizes {
            val bits = readable(v).map { it.toIntOrNull()?.takeIf { n -> n > 0 } }
            return Sizes(bits.filterNotNull().toSortedSet(), bits.isEmpty() || null in bits)
        }

        /**
         * Keeps only the sizes that [Sizes.values] shows (F02h): the calls of one builder can share one union, and no
         * union grows with their number. The smallest and the largest stay, so a weak size is never dropped.
         */
        private fun union(all: List<Sizes>): Sizes = Sizes(ends(all.flatMap { it.bits }.toSortedSet()).toSortedSet(), all.any { it.unknown })

        private fun readable(v: ArgValue?): List<String> = when (v) {
            is ArgValue.Const -> listOf(v.v)
            is ArgValue.Possible -> v.values.map { it.v }
            else -> emptyList()
        }

        /**
         * Says which values the code sets when there is more than one, so that no weak value is lost in silence.
         * [values] has one entry per call; [settled] is the size the finding shows, if it shows one.
         */
        private fun uncertain(values: List<ArgValue?>, alg: String?, loc: Location, settled: ArgValue?) {
            val found = values.flatMap { readable(it) }.distinct().sortedWith(compareBy<String>({ it.toIntOrNull() ?: Int.MAX_VALUE }, { it }))
            val unreadable = values.any { readable(it).isEmpty() }
            if (found.isEmpty() || found.size + (if (unreadable) 1 else 0) < 2) return
            val noun = when {
                // For EC the value that cannot be read may be a curve (F02k).
                unreadable && isEc(alg) && found.all { it.toIntOrNull() != null } -> "key size or curve"
                found.all { it.toIntOrNull() != null } -> "key size"
                found.none { it.toIntOrNull() != null } -> "curve"
                else -> "key size or curve"
            }
            val name = alg?.uppercase(Locale.ROOT)?.let { "$it " }.orEmpty()
            val list = found.joinToString(", ") + if (unreadable) ", and one that cannot be read" else ""
            val shown = Args.int(settled)
            fun weak(v: String) = v.toIntOrNull()?.let { it in 1 until RSA_WEAK_BELOW } == true
            // Every size readable and too short: the key is weak whichever is used, and the size rule says so.
            val allWeak = isRsa(alg) && !unreadable && found.all(::weak)
            val mayBeWeak = shown == null && isRsa(alg) && !allWeak && found.any(::weak)
            val below = if (allWeak) ", but all are below $RSA_WEAK_BELOW bits" else ""
            note(mayBeWeak, "The code can use more than one $name$noun ($list); the scan cannot tell which one is used$below", loc)
        }

        private fun note(mayBeWeak: Boolean, what: String, loc: Location) {
            for (place in attribution.locate(loc)) {
                val where = place.symbol?.substringBefore('(')?.replace(";->", ".")?.removePrefix("L")?.replace('/', '.') ?: place.file
                onUncertain(Uncertain(mayBeWeak, what, where))
            }
        }

        /** An RSA generator gets an old builder whose key type cannot be read or is not RSA: the size it sets is not shown (F02k). */
        private fun sizeNotShown(sizes: Sizes, otherTypes: List<String>?, loc: Location) {
            if (sizes.bits.isEmpty()) return
            val list = sizes.bits.joinToString(", ") + if (sizes.unknown) ", and one that cannot be read" else ""
            if (otherTypes != null) {
                note(false, "The code asks for an RSA key but sets key type ${otherTypes.joinToString(", ")}, size $list; the list does not show this size", loc)
                return
            }
            val short = sizes.bits.count { it < RSA_WEAK_BELOW }
            val ifRsa = when {
                short == 0 -> ""
                short == sizes.bits.size && !sizes.unknown -> "; if it is RSA, this is below $RSA_WEAK_BELOW bits"
                else -> "; if it is RSA, one of these sizes is below $RSA_WEAK_BELOW bits"
            }
            note(short > 0, "The code sets the key size $list for a key whose type the scan cannot read$ifRsa", loc)
        }

        /** `KeyPairGenerator.initialize` / `KeyGenerator.init`: the key size, curve or Keystore template of one call. */
        private fun generatorInit(f: CallSite, ps: List<String>, alg: String?): Setting = when (ps.firstOrNull()) {
            "I" -> {
                val p = mapOf("keySize" to arg(f, 1))
                setting(p, union((if (isRsa(alg)) intValues(f) else listOf(arg(f, 1))).map(::sizesOf)))
            }
            null -> setting(emptyMap())
            else -> {
                // A branch may choose the spec (F02g): each one counts.
                val (specs, open) = specsOf(f)
                val parts = specs.map { specSetting(it, alg, f.location) } + listOfNotNull(setting(emptyMap()).takeIf { open })
                parts.singleOrNull() ?: anyOf(parts)
            }
        }

        private fun setting(p: Map<String, ArgValue>, sizes: Sizes = sizesOf(p["keySize"])): Setting {
            // A curve says more than the size next to it (a Keystore spec has both: the default size and the curve).
            val curve = p["curve"]
            val said = curve ?: argOf(sizes.values().filter { it != UNKNOWN_SIZE }) ?: p["keySize"]
            val unreadable = sizes.unknown && curve == null && sizes.bits.isNotEmpty()
            return Setting(p, sizes, listOfNotNull(said, ArgValue.Runtime.takeIf { unreadable }).ifEmpty { listOf(null) })
        }

        /** One call that may get any of [parts]: a value counts only if all of them agree. */
        private fun anyOf(parts: List<Setting>): Setting {
            val p = mutableMapOf<String, ArgValue>()
            for (key in listOf("keySize", "curve")) oneValue(parts.map { it.params[key] })?.let { p[key] = it }
            if (determined(p)) parts.map { it.params["keySizeSource"] }.distinct().singleOrNull()?.let { p["keySizeSource"] = it }
            dropUnseenSize(p, parts.map { it.params })
            return Setting(p, union(parts.map { it.sizes }), parts.flatMap { it.said })
        }

        /** A readable size, or no size at all and a readable curve, which then gives it (F02f). */
        private fun determined(p: Map<String, ArgValue>): Boolean =
            p["keySize"] is ArgValue.Const || (p["keySize"] == null && p["curve"] is ArgValue.Const)

        /**
         * F02g: where the curves differ, a size stays only if the code states it in every part. A platform default next
         * to no curve would name a P-256 key that may not exist.
         */
        private fun dropUnseenSize(p: MutableMap<String, ArgValue>, parts: List<Map<String, ArgValue>>) {
            if (p["curve"] != ArgValue.Runtime || parts.all { it["keySizeSource"] == ArgValue.Const("observed") }) return
            // A default next to a part without a size is no size either (F02f).
            if (p["keySize"] is ArgValue.Const || parts.any { it["keySizeSource"] == ArgValue.Const("default") }) p.remove("keySize")
            p.remove("keySizeSource")
        }

        private fun specSetting(spec: CallSite, alg: String?, loc: Location): Setting {
            val p = mutableMapOf<String, ArgValue>()
            var sizes: Sizes? = null
            when {
                isCall(spec, EC_GEN_SPEC, "<init>") -> p["curve"] = arg(spec, 1)
                isCall(spec, RSA_GEN_SPEC, "<init>") -> {
                    p["keySize"] = arg(spec, 1)
                    sizes = union(intValues(spec).map(::sizesOf))
                }
                isCall(spec, KPGS_OLD_BUILDER, "build") -> spec.argOrigins.firstOrNull()?.let { root(it) }?.let { at[it] }?.let { builder ->
                    // The size as for the new builder, and no platform default: without a stated size it is not determined.
                    val t = template(builder, alg)
                    t.curve?.let { p["curve"] = it }
                    // A key type that is not the generator's: the size may belong to another algorithm.
                    if (t.stated && !(isRsa(alg) && t.otherKeyType)) {
                        t.size?.let {
                            p["keySize"] = it
                            if (it is ArgValue.Const) p["keySizeSource"] = ArgValue.Const("observed")
                        }
                        sizes = t.sizes
                    } else if (t.stated) {
                        sizeNotShown(t.sizes, t.otherTypes, loc)
                    }
                }
                isCall(spec, KGPS_BUILDER, "build") -> spec.argOrigins.firstOrNull()?.let { root(it) }?.let { at[it] }?.let { builder ->
                    val t = template(builder, alg)
                    t.curve?.let { p["curve"] = it }
                    // The platform default applies only when the builder sets neither a size nor a spec (F02f).
                    val default = alg?.takeIf { t.plain }?.let { defaults.keystoreKeySize[it.uppercase()] }
                    val size = if (t.stated) t.size else default?.let { ArgValue.Const(it.toString()) }
                    sizes = if (t.stated) t.sizes else sizesOf(size)
                    if (size != null) {
                        p["keySize"] = size
                        if (size is ArgValue.Const) p["keySizeSource"] = ArgValue.Const(if (t.stated) "observed" else "default")
                        // Android gives ed25519 and x25519 256 bits as well: the size does not say which curve it is.
                        if (size == AMBIGUOUS_EC_SIZE && isEc(alg) && t.curve !is ArgValue.Const && t.specSet) p["curve"] = ArgValue.Runtime
                    } else if (isEc(alg) && t.curve is ArgValue.Const) {
                        p["keySizeSource"] = ArgValue.Const("observed")
                    }
                }
            }
            return setting(p, sizes ?: sizesOf(p["keySize"]))
        }

        /**
         * Hashing purpose from intra-procedural flow (§5.1.6): the result of `digest(..)` passed to a `Signature` call is
         * `signature`, to a `Mac` call `integrity`. `key-derivation` (into `SecretKeySpec`) is found by [digestAsKdf].
         */
        private fun digestFlow(f: CallSite): Purpose? {
            if (f.methodName != "digest") return null
            val users = sites.filter { u -> u.argOrigins.indices.any { i -> (i > 0 || u.kind == InvokeKind.STATIC) && root(u.argOrigins[i]) == f.instructionIndex } }
            return when {
                users.any { it.ownerType == SIGNATURE } -> Purpose.SIGNATURE
                users.any { it.ownerType == MAC } -> Purpose.INTEGRITY
                else -> null
            }
        }

        /** `MessageDigest.digest(x)` whose result becomes a `SecretKeySpec` key: a digest used as a KDF (§5.1.4 last row). */
        private fun digestAsKdf(f: CallSite, p: MutableMap<String, ArgValue>, flags: MutableSet<AlgFlag>): Boolean {
            val intoKey = sites.any { k -> isCall(k, SECRET_KEY_SPEC, "<init>") && root(k.argOrigins.getOrNull(1)) == f.instructionIndex }
            if (!intoKey && f.methodName == "digest") return false
            val input = if (params(f).firstOrNull() == "[B") arg(f, 1) else null
            if (input != null && Args.isConstant(input)) {
                flags += AlgFlag.KDF_INPUT_CONST
                p["input"] = Args.secret(input, "[B")!!
            }
            return intoKey
        }

        private fun cipherDefaults(alg: String, p: MutableMap<String, ArgValue>, flags: MutableSet<AlgFlag>) {
            val parts = alg.split('/')
            if (parts.size == 1) {
                defaults.cipher[alg.uppercase()]?.let { d ->
                    p["mode"] = ArgValue.Const(d.mode)
                    p["padding"] = ArgValue.Const(d.padding)
                    flags += d.flag
                }
            }
            val oaep = OAEP.find(parts.getOrNull(2) ?: "")
            if (oaep != null && defaults.oaepMgf1SameAsOaep && "mgfDigest" !in p) {
                p["mgfDigest"] = ArgValue.Const(oaep.groupValues[1])
                p["mgf1Default"] = ArgValue.Const("true")
            }
        }

        private fun pbe(spec: CallSite, p: MutableMap<String, ArgValue>) {
            Args.secret(arg(spec, 1), "[C")?.takeIf { it !is ArgValue.Runtime }?.let { p["password"] = it }
            val n = params(spec).size
            if (n >= 2) p["saltConstant"] = ArgValue.Const(Args.isConstant(arg(spec, 2)).toString())
            if (n >= 3) p["iterations"] = arg(spec, 3)
            if (n >= 4) p["keyLength"] = arg(spec, 4)
        }

        private fun pbeFlags(spec: CallSite): Set<AlgFlag> = if (Args.isConstant(arg(spec, 1))) setOf(AlgFlag.KDF_INPUT_CONST) else emptySet()

        /** Key material: PKCS#8 is SECRET (shape only); X.509 SPKI bytes are public. */
        private fun material(spec: CallSite): ArgValue {
            val bytes = arg(spec, 1)
            return if (spec.ownerType == PKCS8_SPEC) Args.secret(bytes, "[B")!! else bytes
        }

        private fun materialConfidence(spec: CallSite) = if (Args.isConstant(arg(spec, 1))) Confidence.HIGH else Confidence.LOW

        private fun seedInto(v: ArgValue, type: String, p: MutableMap<String, ArgValue>, flags: MutableSet<AlgFlag>) {
            if (!Args.isConstant(v)) return
            flags += AlgFlag.CONST_SEED
            p["seed"] = Args.secret(v, if (type == "[B") "[B" else "[C")!!
        }

        private fun seed(s: CallSite, api: String, v: ArgValue, type: String, alg: ArgValue = ArgValue.Runtime) {
            val p = sortedMapOf<String, ArgValue>()
            val flags = mutableSetOf<AlgFlag>()
            seedInto(v, type, p, flags)
            add(s, api, alg, null, p, flags, confidence = if (flags.isEmpty()) Confidence.LOW else Confidence.HIGH)
        }

        /** `SecretKeySpec(key, alg)` / `(key, off, len, alg)`: a constant key gives only its shape (§5.5). */
        private fun secretKeySpec(s: CallSite) {
            val ps = params(s)
            val alg = arg(s, ps.size)
            val key = arg(s, 1)
            if (key is ArgValue.Const) {
                val shape = Args.shape(key.v, "[B")
                out += SecretKeyFound(s.location, null, usage, Confidence.HIGH, ANALYZER, Args.text(alg) ?: RUNTIME, shape.secret, shape.sha256IfHighEntropy, "SecretKeySpec")
            } else if (key is ArgValue.Possible) {
                out += SecretKeyFound(s.location, null, usage, Confidence.MEDIUM, ANALYZER, Args.text(alg) ?: RUNTIME, Args.secret(key, "[B") as ArgValue.Secret, null, "SecretKeySpec")
            } else {
                // The size only on exactly `AES`: other names (HMAC, ChaCha20) keep their own rules.
                val size = s.keyBits?.takeIf { alg == ArgValue.Const("AES") }
                add(s, "SecretKeySpec", alg, null, size?.let { mapOf("keySize" to ArgValue.Const(it.toString())) }.orEmpty())
            }
        }

        private fun sslContext(g: CallSite) {
            out += ProtocolConfigFound(g.location, null, usage, Args.confidence(arg(g, 0)), ANALYZER, null, Args.text(arg(g, 0)), null, null, TLS_STACK, null, null, emptyList())
        }

        /** `setProtocols` / `setEnabledProtocols` / `setCipherSuites` / `setEnabledCipherSuites` (`["runtime"]` when not constant). */
        private fun protocols(s: CallSite) {
            val values = Args.strings(arg(s, 1)) ?: listOf(RUNTIME)
            val suites = s.methodName.endsWith("CipherSuites")
            out += ProtocolConfigFound(
                s.location, null, usage, Args.confidence(arg(s, 1)), ANALYZER,
                if (suites) null else values, null, if (suites) values else null, null, TLS_STACK, null, null, emptyList(),
            )
        }

        /**
         * `SSLParameters.setNamedGroups`: the key exchange groups the code asks for, never proof that a connection used
         * one. `null` goes back to the default and an empty list names no group, so neither is listed.
         */
        private fun namedGroups(s: CallSite) {
            if (s.argSources.getOrNull(1) == ConstantTracker.NULL_REF) return
            val names = Args.strings(arg(s, 1))?.filter { it.isNotBlank() }?.map(TlsGroups::name) ?: listOf(RUNTIME)
            if (names.isEmpty()) return
            out += ProtocolConfigFound(s.location, null, usage, Args.confidence(arg(s, 1)), ANALYZER, null, null, null, names, TLS_STACK, null, null, emptyList())
        }

        /** `CertificateFactory.generateCertificate(new ByteArrayInputStream(bytes))`: certificate material flow. */
        private fun certificate(s: CallSite) {
            val type = receiver(s)?.let { at[it] }?.takeIf { isCall(it, CERT_FACTORY, "getInstance") }?.let { arg(it, 0) } ?: ArgValue.Runtime
            val bytes = made(s, 1)?.takeIf { isCall(it, BYTE_INPUT, "<init>") }?.let { arg(it, 1) } ?: ArgValue.Runtime
            add(s, "CertificateFactory.generateCertificate", type, null, sortedMapOf("material" to bytes), confidence = if (Args.isConstant(bytes)) Confidence.HIGH else Confidence.LOW)
        }

        /**
         * What a Keystore builder sets: one entry per size it may set, and the curve its specs name. [plain] when it sets
         * neither a size nor a spec, and only then the platform default applies (F02f). [stated] when the code states a
         * size; then [size] is the one all calls agree on (`Runtime` when they differ) and [sizes] is their union.
         */
        private inner class Template(
            val stated: Boolean, val size: ArgValue?, val sizes: Sizes, val curve: ArgValue?, val plain: Boolean, val specSet: Boolean,
            /** A `setKeyType` call of the old builder that is unreadable or names another algorithm. */
            val otherKeyType: Boolean,
            /** The other types that are set; null when the key may still be of this algorithm: the type is not known (F02k). */
            val otherTypes: List<String>?,
        )

        // One per builder and algorithm (F02h): a builder with n setters whose spec goes to n calls is read once.
        private val templates = mutableMapOf<Pair<Int, String?>, Template>()

        private fun template(builder: CallSite, alg: String?): Template = templates.getOrPut(builder.instructionIndex to alg) {
            val calls = callsOn(builder.instructionIndex)
            val sizes = builderSizes(calls, alg)
            val other = calls.any { it.methodName == "setKeyType" && !Args.text(arg(it, 1)).equals(alg, ignoreCase = true) }
            val types = calls.filter { it.methodName == "setKeyType" }.map { readable(arg(it, 1)) }
            val named = types.flatten().distinct().sorted()
            val otherTypes = named.takeIf { types.none { t -> t.isEmpty() } && named.none { it.equals(alg, ignoreCase = true) } }
            Template(sizes.isNotEmpty(), oneValue(sizes), union(sizes.map(::sizesOf)), curve(calls), plain(calls), specSet(calls), other, otherTypes)
        }

        private fun plain(calls: List<CallSite>) = calls.none { it.methodName == "setKeySize" || it.methodName == "setAlgorithmParameterSpec" }

        private fun specSet(calls: List<CallSite>) = calls.any { it.methodName == "setAlgorithmParameterSpec" }

        private fun isEc(alg: String?): Boolean = alg?.uppercase(Locale.ROOT) in EC_NAMES

        /**
         * The sizes a builder sets: `setKeySize` and, for RSA, the sizes of its `RSAKeyGenParameterSpec`s (C17 review).
         * Without `setKeySize`, each `setAlgorithmParameterSpec` of an RSA builder counts, `Runtime` where the spec
         * cannot be read. Empty when no size is stated.
         */
        private fun builderSizes(calls: List<CallSite>, alg: String?): List<ArgValue> {
            val set = calls.filter { it.methodName == "setKeySize" }.flatMap { if (isRsa(alg)) intValues(it) else listOf(arg(it, 1)) }
            val specs = calls.filter { it.methodName == "setAlgorithmParameterSpec" }.map { specsOf(it) }
            val ofSpecs = specs.flatMap { (made, open) ->
                made.flatMap { if (isCall(it, RSA_GEN_SPEC, "<init>")) intValues(it) else listOf(ArgValue.Runtime) } +
                    listOfNotNull(ArgValue.Runtime.takeIf { open })
            }
            if (set.isNotEmpty()) return set + ofSpecs.filter { readable(it).isNotEmpty() }
            val rsa = isRsa(alg) || specs.any { (made, _) -> made.any { isCall(it, RSA_GEN_SPEC, "<init>") } }
            return if (rsa) ofSpecs else emptyList()
        }

        /** The curve of each spec a `setAlgorithmParameterSpec` call of the builder may get; null where it names none. */
        private fun curves(calls: List<CallSite>): List<ArgValue?> = calls.filter { it.methodName == "setAlgorithmParameterSpec" }.flatMap { f ->
            val (made, open) = specsOf(f)
            made.map { s -> if (isCall(s, EC_GEN_SPEC, "<init>")) arg(s, 1) else null } +
                if (open) listOf<ArgValue?>(null) else emptyList()
        }

        private fun curve(calls: List<CallSite>): ArgValue? = oneValue(curves(calls))

        /** The value all calls agree on; `Runtime` when they differ. */
        private fun oneValue(values: List<ArgValue?>): ArgValue? = values.distinct().let { if (it.size > 1) ArgValue.Runtime else it.singleOrNull() }

        /** Whether the specs that all `initialize` / `init` calls on [generator] may get name curves that differ (F02g). */
        private fun curvesDiffer(generator: CallSite): Boolean = differing.getOrPut(generator.instructionIndex) {
            val curves = callsOn(generator.instructionIndex).filter(::isInit).flatMap { call ->
                val (specs, open) = specsOf(call)
                specs.map { curveOf(it) } + if (open) listOf<ArgValue?>(null) else emptyList()
            }
            oneValue(curves) == ArgValue.Runtime
        }

        private fun curveOf(spec: CallSite): ArgValue? = when {
            isCall(spec, EC_GEN_SPEC, "<init>") -> arg(spec, 1)
            // The curve does not depend on the algorithm; the kept template saves reading the builder again (F02h).
            isCall(spec, KGPS_BUILDER, "build") -> spec.argOrigins.firstOrNull()?.let { root(it) }?.let { at[it] }?.let { template(it, null).curve }
            else -> null
        }

        /** A `KeyGenParameterSpec.Builder` chain → one Keystore key template (§5.1.4 row 2; sizes from M0-09 F4). */
        private fun keyTemplate(b: CallSite) {
            val calls = callsOn(b.instructionIndex)
            val build = calls.firstOrNull { it.methodName == "build" }
            val generator = build?.let { initOfSpec[it.instructionIndex] }?.let { receiver(it) }?.let { at[it] }
            // With no generator here, only what the builder itself proves names the algorithm.
            val alg = if (generator != null) Args.text(arg(generator, 0)) else "RSA".takeIf { onlyRsaFits(calls) }
            fun all(name: String) = calls.filter { it.methodName == name }
            // A yes/no setting that the calls give differently is not known (C17).
            fun flag(name: String) = all(name).map { Args.bool(arg(it, 1)) }.distinct().singleOrNull()
            val sizes = builderSizes(calls, alg)
            val all = union(sizes.map(::sizesOf))
            val list = if (isRsa(alg) && all.isList) all.values() else emptyList()
            val observed = if (list.isEmpty()) Args.int(oneValue(sizes)) ?: all.bits.singleOrNull()?.takeIf { isRsa(alg) && !all.unknown } else null
            uncertain(sizes, alg, b.location, settled = observed?.let { ArgValue.Const(it.toString()) })
            uncertain(curves(calls), alg, b.location, settled = null)
            // A size or spec that is set, or a generator whose curves differ, never gets the platform default.
            val curve = curve(calls)
            val defaultAllowed = generator != null && plain(calls) && !curvesDiffer(generator)
            val size = observed ?: alg?.takeIf { defaultAllowed }?.let { defaults.keystoreKeySize[it.uppercase()] }
            val sizeSource = when {
                observed != null -> "observed"
                size != null -> "default"
                else -> "unknown"
            }
            // Every value any call sets: which call runs is not known.
            fun list(name: String) = all(name).flatMap { Args.strings(arg(it, 1)) ?: listOf(RUNTIME) }.sorted().distinct()
            val auth = "setUserAuthenticationRequired"
            val authDiffers = all(auth).map { Args.bool(arg(it, 1)) }.distinct().size > 1
            val alias = Args.text(arg(b, 1))
            val props = KeyTemplateProps(
                alias, size, sizeSource, purposes(arg(b, 2)), list("setBlockModes"), (list("setEncryptionPaddings") + list("setSignaturePaddings")).sorted().distinct(),
                list("setDigests"), flag("setIsStrongBoxBacked"),
                if (authDiffers) null else flag(auth) ?: true.takeIf { all("setUserAuthenticationParameters").isNotEmpty() },
                flag("setUnlockedDeviceRequired"), true.takeIf { all("setAttestationChallenge").isNotEmpty() },
            )
            val ecCurve = (curve as? ArgValue.Const)?.v?.takeIf { isEc(alg) }
            val confidence = when {
                alg == null -> Confidence.LOW
                generator == null -> Confidence.MEDIUM
                else -> Confidence.HIGH
            }
            out += KeyTemplateFound(b.location, null, usage, confidence, ANALYZER, alias, alg ?: RUNTIME, props, list, ecCurve, isEc(alg) && ecCurve == null && specSet(calls))
        }

        /**
         * The builder names something only an RSA key takes (an `RSAKeyGenParameterSpec`, an RSA padding, the key type
         * RSA), and everything else it sets is readable and fits RSA too (F02c). Branches are not followed, so one call
         * for another algorithm is enough to leave the algorithm open.
         */
        private fun onlyRsaFits(calls: List<CallSite>): Boolean {
            var hint = false
            for (c in calls) {
                when (c.methodName) {
                    "setAlgorithmParameterSpec" -> {
                        val (specs, open) = specsOf(c)
                        if (open || specs.isEmpty() || !specs.all { isCall(it, RSA_GEN_SPEC, "<init>") }) return false
                        hint = true
                    }
                    "setEncryptionPaddings", "setSignaturePaddings" -> {
                        val paddings = Args.strings(arg(c, 1)) ?: return false
                        // "NoPadding" fits AES too: it does not argue against RSA only when the same call names an RSA padding (F02k).
                        val unpadded = NO_PADDING.takeIf { c.methodName == "setEncryptionPaddings" && paddings.any { it in RSA_PADDINGS } }
                        if (!paddings.all { it in RSA_PADDINGS || it == unpadded }) return false
                        if (paddings.any { it in RSA_PADDINGS }) hint = true
                    }
                    "setBlockModes" -> if (Args.strings(arg(c, 1))?.all { it == "ECB" } != true) return false
                    "setKeyType" -> {
                        if (!Args.text(arg(c, 1)).equals("RSA", ignoreCase = true)) return false
                        hint = true
                    }
                }
            }
            return hint
        }

        /**
         * An old `KeyPairGeneratorSpec.Builder` whose spec goes to no generator of this method (with one, the generator
         * gets the size). A template is made only when the builder itself says RSA.
         */
        private fun oldKeyTemplate(b: CallSite) {
            val calls = callsOn(b.instructionIndex)
            val build = calls.firstOrNull { it.methodName == "build" }
            if (build != null && initOfSpec[build.instructionIndex] != null) return
            if (!onlyRsaFits(calls)) return
            val sizes = builderSizes(calls, "RSA")
            val all = union(sizes.map(::sizesOf))
            val list = if (all.isList) all.values() else emptyList()
            val observed = all.bits.singleOrNull()?.takeIf { !all.unknown }
            uncertain(sizes, "RSA", b.location, settled = observed?.let { ArgValue.Const(it.toString()) })
            val alias = calls.filter { it.methodName == "setAlias" }.map { Args.text(arg(it, 1)) }.distinct().singleOrNull()
            val source = if (observed != null) "observed" else "unknown"
            val props = KeyTemplateProps(alias, observed, source, emptyList(), emptyList(), emptyList(), emptyList(), null, null, null, null)
            out += KeyTemplateFound(b.location, null, usage, Confidence.MEDIUM, ANALYZER, alias, "RSA", props, list, null, false)
        }

        private fun purposes(v: ArgValue): List<String> {
            val bits = Args.int(v) ?: return listOf(RUNTIME)
            return PURPOSES.filter { (bit, _) -> bits and bit != 0 }.map { it.second }.sorted()
        }
    }

    /** The more specific of two purposes: key-derivation, then signature, then integrity (§5.1.6). */
    private fun strongest(a: Purpose?, b: Purpose?): Purpose? = listOfNotNull(a, b).minByOrNull { PURPOSE_RANK.indexOf(it) }

    /** Moves a finding to the method that owns synthetic code; one copy per caller of an outline. */
    private fun relocate(f: RawFinding): List<RawFinding> = attribution.locate(f.loc).map { loc -> withLocation(f, loc, Attribution.codeHint(loc.symbol)) }

    private fun withLocation(f: RawFinding, loc: Location, hint: OwnerHint?): RawFinding = when (f) {
        is AlgorithmUse -> f.copy(loc = loc, componentHint = hint)
        is SecretKeyFound -> f.copy(loc = loc, componentHint = hint)
        is KeyTemplateFound -> f.copy(loc = loc, componentHint = hint)
        is PrivateKeyFound -> f.copy(loc = loc, componentHint = hint)
        is ProtocolConfigFound -> f.copy(loc = loc, componentHint = hint)
        else -> f
    }

    public companion object {
        /** The values a list of sizes shows: all of them, or the smallest and the largest half of [SIZES_SHOWN]. */
        private fun ends(bits: Collection<Int>): List<Int> {
            val all = bits.toList()
            return if (all.size <= SIZES_SHOWN) all else all.take(SIZES_SHOWN / 2) + all.takeLast(SIZES_SHOWN / 2)
        }


        public const val ANALYZER: String = "dex"
        private const val RUNTIME = "runtime"
        /** The algorithm text of an API that takes none (`new SecureRandom(seed)`): the platform default DRBG. */
        private const val PLATFORM_DEFAULT = "platform-default"
        /** Placeholder: the TLS analyzer replaces it with the resolved stack (platform or bundled:conscrypt@…). */
        public const val TLS_STACK: String = "jsse"
        private const val STRING = "Ljava/lang/String;"
        private const val KDF_PARAMETERS = "Ljavax/crypto/KDFParameters;"
        private const val MAX_CHAIN = 64
        private val RSA_SPECS = setOf(RSA_PUBLIC_SPEC, RSA_PRIVATE_SPEC, RSA_PRIVATE_CRT_SPEC)
        private val EC_SPECS = setOf(EC_PUBLIC_SPEC, EC_PRIVATE_SPEC)
        private const val OBJECT = "Ljava/lang/Object;"
        private const val KEY_FACTORY_SPI = "Ljava/security/KeyFactorySpi;"
        /** The `KeyFactorySpi` methods, without their return types. */
        private val SPI_METHODS = setOf(
            "engineGeneratePublic(Ljava/security/spec/KeySpec;)", "engineGeneratePrivate(Ljava/security/spec/KeySpec;)",
            "engineGetKeySpec(Ljava/security/Key;Ljava/lang/Class;)", "engineTranslateKey(Ljava/security/Key;)",
        )
        /** RSA keys below this size are weak (`WEAK-RSA-LT2048`). */
        private const val RSA_WEAK_BELOW = 2048
        /** Smaller odd numbers are not read as a modulus. */
        private const val MIN_MODULUS_BITS = 256
        /** The longest text read as an encoded key; the tracker keeps no longer constant. */
        private const val MAX_ENCODED = 4096
        /** `limits.maxRsaModulusBits` as shipped. */
        private const val MAX_RSA_BITS = 16384
        private const val DECIMAL = 10
        private const val HEX = 16
        /** `KeyProperties` paddings that only RSA keys take. */
        private val RSA_PADDINGS = setOf("PKCS1Padding", "OAEPPadding", "PKCS1", "PSS")
        private const val NO_PADDING = "NoPadding"
        /** `limits.maxRsaPublicExponent` as shipped. */
        private const val MAX_PUBLIC_EXPONENT = 1L shl 32
        /** Owners that do not set up a cipher they are given. */
        private val PLATFORM = listOf("Ljava/", "Ljavax/", "Landroid/", "Lkotlin/jvm/internal/Intrinsics;")
        private const val UNKNOWN_SIZE = "unknown"
        private const val SIZES_SHOWN = 16
        private const val CERTIFICATE = "Ljava/security/cert/Certificate;"
        private val PARAM_TYPE = Regex("\\[*(?:L[^;]+;|[ZBSCIJFDV])")
        private val OAEP = Regex("^OAEPWith(.+)AndMGF1Padding$", RegexOption.IGNORE_CASE)
        private val AES_NAME = Regex("^AES(_(128|192|256))?(/|$)")
        private val EC_NAMES = setOf("EC", "ECDSA", "ECDH")
        private val AMBIGUOUS_EC_SIZE = ArgValue.Const("256")
        private val DOUBLE_KEY_MODES = setOf("XTS", "SIV")
        private val TLS_OWNERS = setOf(SSL_PARAMETERS, SSL_SOCKET, SSL_ENGINE, SSL_SERVER_SOCKET)
        private val PROTOCOL_SETTERS = setOf("setProtocols", "setCipherSuites", "setEnabledProtocols", "setEnabledCipherSuites")

        private val PURPOSE_RANK = listOf(Purpose.KEY_DERIVATION, Purpose.SIGNATURE, Purpose.INTEGRITY, Purpose.UNKNOWN)

        /** `Cipher.ENCRYPT_MODE` … `UNWRAP_MODE`. */
        private val CIPHER_MODES = mapOf(1 to "encrypt", 2 to "decrypt", 3 to "wrap", 4 to "unwrap")

        /** `KeyProperties.PURPOSE_*` bits. */
        private val PURPOSES = listOf(1 to "ENCRYPT", 2 to "DECRYPT", 4 to "SIGN", 8 to "VERIFY", 32 to "WRAP_KEY", 64 to "AGREE_KEY", 128 to "ATTEST_KEY")

        private val ORDER: Comparator<RawFinding> = compareBy<RawFinding>({ it.loc.file }, { it.loc.symbol ?: "" }, { it.loc.offset ?: -1 }, { it::class.simpleName })
            .thenBy { (it as? AlgorithmUse)?.sinkApi ?: "" }
    }
}
