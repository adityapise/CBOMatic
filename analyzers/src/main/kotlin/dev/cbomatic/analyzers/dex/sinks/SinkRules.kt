package dev.cbomatic.analyzers.dex.sinks

import dev.cbomatic.analyzers.dex.CallSite
import dev.cbomatic.analyzers.dex.ConstantTracker
import dev.cbomatic.analyzers.dex.InvokeKind
import dev.cbomatic.analyzers.dex.sinks.SinkTable.BYTE_INPUT
import dev.cbomatic.analyzers.dex.sinks.SinkTable.CERT_FACTORY
import dev.cbomatic.analyzers.dex.sinks.SinkTable.CIPHER
import dev.cbomatic.analyzers.dex.sinks.SinkTable.DIGEST
import dev.cbomatic.analyzers.dex.sinks.SinkTable.EC_GEN_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.GCM_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.GET_INSTANCE
import dev.cbomatic.analyzers.dex.sinks.SinkTable.IV_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KEYGEN
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KEYSTORE
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KEY_AGREEMENT
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KEY_FACTORY
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KGPS_BUILDER
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KPG
import dev.cbomatic.analyzers.dex.sinks.SinkTable.MAC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.OAEP_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.PBE_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.PKCS8_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.RSA_GEN_SPEC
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
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.KeyTemplateFound
import dev.cbomatic.api.KeyTemplateProps
import dev.cbomatic.api.Location
import dev.cbomatic.api.ProtocolConfigFound
import dev.cbomatic.api.Purpose
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.SecretKeyFound
import dev.cbomatic.api.Usage
import java.util.Locale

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
    /** Told, in plain words, where the code sets more than one key size or curve and which values (C17). */
    private val onUncertain: (Uncertain) -> Unit = {},
) {

    /** [what] the code sets at [place]; [mayBeWeak] when an RSA size below 2048 is possible and no size is shown. */
    public data class Uncertain(val mayBeWeak: Boolean, val what: String, val place: String)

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

        private fun isFluent(s: CallSite) = s.kind != InvokeKind.STATIC && s.descriptor.substringAfter(')') == s.ownerType

        /** The object a link points at, through fluent setters (`builder.setX(..)` returns the builder). */
        private fun root(index: Int?, depth: Int = 0): Int? {
            if (index == null || depth > MAX_CHAIN) return index
            val s = at[index] ?: return index
            return if (isFluent(s)) root(s.argOrigins.firstOrNull(), depth + 1) ?: index else index
        }

        private fun receiver(s: CallSite): Int? = if (s.kind == InvokeKind.STATIC) null else root(s.argOrigins.firstOrNull())

        /** Calls whose receiver is the object made at [index]. */
        private fun callsOn(index: Int) = sites.filter { it.instructionIndex != index && receiver(it) == index }

        /** The call that made argument [pos] of [s]. */
        private fun made(s: CallSite, pos: Int): CallSite? = root(s.argOrigins.getOrNull(pos))?.let { at[it] }

        private fun arg(s: CallSite, pos: Int): ArgValue = s.resolvedArgs.getOrElse(pos) { ArgValue.Runtime }

        private fun params(s: CallSite): List<String> = PARAM_TYPE.findAll(s.descriptor.substringAfter('(').substringBefore(')')).map { it.value }.toList()

        /** Position in [CallSite.resolvedArgs] of parameter [p] (the receiver is position 0 for instance calls). */
        private fun pos(s: CallSite, p: Int) = if (s.kind == InvokeKind.STATIC) p else p + 1

        private fun isCall(s: CallSite?, owner: String, name: String) = s != null && s.ownerType == owner && s.methodName == name

        fun findings(): List<RawFinding> {
            for (s in sites) {
                when {
                    s.methodName == "getInstance" && s.kind == InvokeKind.STATIC && s.ownerType in GET_INSTANCE -> getInstance(s)
                    s.methodName == "getInstance" && s.kind == InvokeKind.STATIC && s.ownerType == SSL_CONTEXT -> sslContext(s)
                    isCall(s, KGPS_BUILDER, "<init>") -> keyTemplate(s)
                    isCall(s, TINK_TEMPLATES, "get") -> add(s, "Tink.KeyTemplates.get", arg(s, 0), null)
                    s.ownerType in TLS_OWNERS && s.methodName in PROTOCOL_SETTERS -> protocols(s)
                    isCall(s, CERT_FACTORY, "generateCertificate") -> certificate(s)
                }
            }
            // Second pass: objects no follow-up link consumed get their own findings.
            for (s in sites) {
                if (s.instructionIndex in consumed) continue
                when {
                    isCall(s, SECRET_KEY_SPEC, "<init>") -> secretKeySpec(s)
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

        private fun getInstance(g: CallSite) {
            val alg = arg(g, 0)
            val provider = when (params(g).getOrNull(1)) {
                STRING -> arg(g, 1)
                null -> null
                else -> ArgValue.Runtime
            }
            val p = sortedMapOf<String, ArgValue>()
            val flags = mutableSetOf<AlgFlag>()
            val functions = sortedSetOf<String>()
            var purpose: Purpose? = null
            var deviceInput = false
            // One entry per `initialize` / `init` call: what that call alone would set.
            val generations = mutableListOf<Map<String, ArgValue>>()
            val algName = Args.text(alg)
            for (f in callsOn(g.instructionIndex)) {
                val ps = params(f)
                when (g.ownerType) {
                    CIPHER -> if (f.methodName == "init") cipherInit(f, ps, p, flags, functions)
                    SIGNATURE -> when (f.methodName) {
                        "initSign" -> functions += "sign"
                        "initVerify" -> functions += "verify"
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
            // Appendix C step 5: a device identifier hashed into a key.
            if (purpose == Purpose.KEY_DERIVATION && deviceInput) flags += AlgFlag.KDF_INPUT_DEVICE_ID
            if (g.ownerType == DIGEST && purpose == null) purpose = Purpose.UNKNOWN
            if (functions.isNotEmpty()) p["functions"] = ArgValue.Const(functions.joinToString(","))
            if (g.ownerType == CIPHER && algName != null) cipherDefaults(algName, p, flags)
            if (g.ownerType == CIPHER && g.keyBits != null && keyLengthIsAesSize(alg)) p["keySize"] = ArgValue.Const(g.keyBits.toString())
            add(g, "${simpleName(g.ownerType)}.getInstance", alg, provider, p, flags, purpose)
        }

        /**
         * `KeyStore.load(null, password)` makes an empty store in memory: no file is opened, so a constant password
         * protects nothing (TRI01-6). A stream that is not known to be null counts as a real one.
         */
        private fun nullStream(load: CallSite): Boolean = load.argSources.getOrNull(1) == ConstantTracker.NULL_REF

        /** `Cipher.init(mode, key[, spec | params][, random])`: observed function, IV and GCM tag. */
        private fun cipherInit(f: CallSite, ps: List<String>, p: MutableMap<String, ArgValue>, flags: MutableSet<AlgFlag>, functions: MutableSet<String>) {
            Args.int(arg(f, 1))?.let { mode -> CIPHER_MODES[mode]?.let { functions += it } }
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
            if (aesInMethod()) p["cipher"] = ArgValue.Const("AES")
            add(s, "GCMParameterSpec", ArgValue.Const("GCM"), null, p)
        }

        /** An AES name on a `SecretKeySpec`, `Cipher.getInstance` or `KeyGenerator.getInstance` of this method. */
        private fun aesInMethod(): Boolean = sites.any { k ->
            val name = when {
                isCall(k, SECRET_KEY_SPEC, "<init>") -> Args.text(arg(k, params(k).size))
                k.methodName == "getInstance" && k.kind == InvokeKind.STATIC && (k.ownerType == CIPHER || k.ownerType == KEYGEN) -> Args.text(arg(k, 0))
                else -> null
            }
            name != null && AES_NAME.containsMatchIn(name.trim().uppercase(Locale.ROOT))
        }

        /**
         * The key size and curve of all `initialize` / `init` calls on one generator (C17). Branches are not followed, so
         * any call may be the one that runs: calls that differ, or one without a readable value, give `Runtime`.
         */
        private fun oneSetting(calls: List<Map<String, ArgValue>>, alg: String?, p: MutableMap<String, ArgValue>, loc: Location) {
            val sizes = calls.map { it["keySize"] }
            settle(sizes, alg)?.let { p["keySize"] = it }
            oneValue(calls.map { it["curve"] })?.let { p["curve"] = it }
            // A curve says more than the size next to it (a Keystore spec has both: the default size and the curve).
            uncertain(calls.map { it["curve"] ?: it["keySize"] }, alg, loc, settled = p["keySize"])
            // The source is known only for a determined size that every call got the same way.
            if (p["keySize"] is ArgValue.Const) calls.map { it["keySizeSource"] }.distinct().singleOrNull()?.let { p["keySizeSource"] = it }
        }

        private fun readable(v: ArgValue?): List<String> = when (v) {
            is ArgValue.Const -> listOf(v.v)
            is ArgValue.Possible -> v.values.map { it.v }
            else -> emptyList()
        }

        /**
         * One size for all calls: the value they agree on. RSA sizes that are all readable and all below
         * [RSA_WEAK_BELOW] give the largest: the key is weak whichever call runs, so the finding stays.
         */
        private fun settle(sizes: List<ArgValue?>, alg: String?): ArgValue? {
            if (alg?.uppercase(Locale.ROOT)?.startsWith("RSA") == true && sizes.isNotEmpty()) {
                val bits = sizes.map { v -> readable(v).map { it.toIntOrNull() } }
                if (bits.all { b -> b.isNotEmpty() && b.all { it != null && it in 1 until RSA_WEAK_BELOW } }) {
                    return ArgValue.Const(bits.flatten().maxOf { it!! }.toString())
                }
            }
            return oneValue(sizes)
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
                found.all { it.toIntOrNull() != null } -> "key size"
                found.none { it.toIntOrNull() != null } -> "curve"
                else -> "key size or curve"
            }
            val name = alg?.uppercase(Locale.ROOT)?.let { "$it " }.orEmpty()
            val list = found.joinToString(", ") + if (unreadable) ", and one that cannot be read" else ""
            val shown = Args.int(settled)
            val mayBeWeak = shown == null && alg?.uppercase(Locale.ROOT)?.startsWith("RSA") == true &&
                found.any { v -> v.toIntOrNull()?.let { it in 1 until RSA_WEAK_BELOW } == true }
            val end = if (shown == null) "" else ", but all are below $RSA_WEAK_BELOW bits, so the list shows $shown"
            for (place in attribution.locate(loc)) {
                val where = place.symbol?.substringBefore('(')?.replace(";->", ".")?.removePrefix("L")?.replace('/', '.') ?: place.file
                onUncertain(Uncertain(mayBeWeak, "The code sets more than one $name$noun ($list); the scan cannot tell which one is used$end", where))
            }
        }

        /** `KeyPairGenerator.initialize` / `KeyGenerator.init`: the key size, curve or Keystore template of one call. */
        private fun generatorInit(f: CallSite, ps: List<String>, alg: String?): Map<String, ArgValue> {
            val p = mutableMapOf<String, ArgValue>()
            when (ps.firstOrNull()) {
                "I" -> p["keySize"] = arg(f, 1)
                null -> Unit
                else -> {
                    val spec = made(f, 1) ?: return p
                    when {
                        isCall(spec, EC_GEN_SPEC, "<init>") -> p["curve"] = arg(spec, 1)
                        isCall(spec, RSA_GEN_SPEC, "<init>") -> p["keySize"] = arg(spec, 1)
                        isCall(spec, KGPS_BUILDER, "build") -> {
                            val t = template(spec.argOrigins.firstOrNull()?.let { root(it) }?.let { at[it] } ?: return p, alg)
                            t.curve?.let { p["curve"] = it }
                            // The platform default applies only when no size is set and the curve is not in doubt.
                            val default = alg?.takeIf { t.curve == null || t.curve is ArgValue.Const }
                                ?.let { defaults.keystoreKeySize[it.uppercase()] }
                            val size = t.keySize ?: default?.let { ArgValue.Const(it.toString()) }
                            if (size != null) {
                                p["keySize"] = size
                                if (size is ArgValue.Const) p["keySizeSource"] = ArgValue.Const(if (t.keySize != null) "observed" else "default")
                            }
                        }
                    }
                }
            }
            return p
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

        /** `CertificateFactory.generateCertificate(new ByteArrayInputStream(bytes))`: certificate material flow. */
        private fun certificate(s: CallSite) {
            val type = receiver(s)?.let { at[it] }?.takeIf { isCall(it, CERT_FACTORY, "getInstance") }?.let { arg(it, 0) } ?: ArgValue.Runtime
            val bytes = made(s, 1)?.takeIf { isCall(it, BYTE_INPUT, "<init>") }?.let { arg(it, 1) } ?: ArgValue.Runtime
            add(s, "CertificateFactory.generateCertificate", type, null, sortedMapOf("material" to bytes), confidence = if (Args.isConstant(bytes)) Confidence.HIGH else Confidence.LOW)
        }

        private inner class Template(val keySize: ArgValue?, val curve: ArgValue?)

        private fun template(builder: CallSite, alg: String?): Template {
            val calls = callsOn(builder.instructionIndex)
            return Template(settle(builderSizes(calls, alg), alg), curve(calls))
        }

        /**
         * The sizes a builder sets: `setKeySize` wins; else, for RSA, the size of each `setAlgorithmParameterSpec`,
         * `Runtime` where the spec cannot be read. Empty when the platform default applies.
         */
        private fun builderSizes(calls: List<CallSite>, alg: String?): List<ArgValue> {
            val set = calls.filter { it.methodName == "setKeySize" }.map { arg(it, 1) }
            if (set.isNotEmpty()) return set
            val specs = calls.filter { it.methodName == "setAlgorithmParameterSpec" }.map { made(it, 1) }
            val rsa = alg?.uppercase(Locale.ROOT)?.startsWith("RSA") == true || specs.any { isCall(it, RSA_GEN_SPEC, "<init>") }
            if (!rsa) return emptyList()
            return specs.map { s -> s?.takeIf { isCall(it, RSA_GEN_SPEC, "<init>") }?.let { arg(it, 1) } ?: ArgValue.Runtime }
        }

        /** The curve of each `setAlgorithmParameterSpec` call of the builder; null where it names none. */
        private fun curves(calls: List<CallSite>): List<ArgValue?> = calls.filter { it.methodName == "setAlgorithmParameterSpec" }
            .map { f -> made(f, 1)?.takeIf { isCall(it, EC_GEN_SPEC, "<init>") }?.let { arg(it, 1) } }

        private fun curve(calls: List<CallSite>): ArgValue? = oneValue(curves(calls))

        /** The value all calls agree on; `Runtime` when they differ. */
        private fun oneValue(values: List<ArgValue?>): ArgValue? = values.distinct().let { if (it.size > 1) ArgValue.Runtime else it.singleOrNull() }

        /** A `KeyGenParameterSpec.Builder` chain → one Keystore key template (§5.1.4 row 2; sizes from M0-09 F4). */
        private fun keyTemplate(b: CallSite) {
            val calls = callsOn(b.instructionIndex)
            val build = calls.firstOrNull { it.methodName == "build" }
            val generator = build?.let { bd ->
                sites.firstOrNull { g -> (g.methodName == "initialize" || g.methodName == "init") && root(g.argOrigins.getOrNull(1)) == bd.instructionIndex }
            }?.let { receiver(it) }?.let { at[it] }
            val alg = generator?.let { Args.text(arg(it, 0)) }
            fun all(name: String) = calls.filter { it.methodName == name }
            // A yes/no setting that the calls give differently is not known (C17).
            fun flag(name: String) = all(name).map { Args.bool(arg(it, 1)) }.distinct().singleOrNull()
            val sizes = builderSizes(calls, alg)
            val observed = Args.int(settle(sizes, alg))
            uncertain(sizes, alg, b.location, settled = observed?.let { ArgValue.Const(it.toString()) })
            uncertain(curves(calls), alg, b.location, settled = null)
            // A size that is set but not determined, or two curves, never get the platform default.
            val curve = curve(calls)
            val defaultAllowed = sizes.isEmpty() && (curve == null || curve is ArgValue.Const)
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
            out += KeyTemplateFound(b.location, null, usage, if (alg != null) Confidence.HIGH else Confidence.LOW, ANALYZER, alias, alg ?: RUNTIME, props)
        }

        private fun purposes(v: ArgValue): List<String> {
            val bits = Args.int(v) ?: return listOf(RUNTIME)
            return PURPOSES.filter { (bit, _) -> bits and bit != 0 }.map { it.second }.sorted()
        }
    }

    /** The more specific of two purposes: key-derivation, then signature, then integrity (§5.1.6). */
    private fun strongest(a: Purpose?, b: Purpose?): Purpose? = listOfNotNull(a, b).minByOrNull { PURPOSE_RANK.indexOf(it) }

    /** Moves a finding to the method that owns synthetic code; one copy per caller of an outline. */
    private fun relocate(f: RawFinding): List<RawFinding> = attribution.locate(f.loc).map { loc -> withLocation(f, loc, Attribution.hint(loc.symbol)) }

    private fun withLocation(f: RawFinding, loc: Location, hint: String?): RawFinding = when (f) {
        is AlgorithmUse -> f.copy(loc = loc, componentHint = hint)
        is SecretKeyFound -> f.copy(loc = loc, componentHint = hint)
        is KeyTemplateFound -> f.copy(loc = loc, componentHint = hint)
        is ProtocolConfigFound -> f.copy(loc = loc, componentHint = hint)
        else -> f
    }

    public companion object {
        public const val ANALYZER: String = "dex"
        private const val RUNTIME = "runtime"
        /** The algorithm text of an API that takes none (`new SecureRandom(seed)`): the platform default DRBG. */
        private const val PLATFORM_DEFAULT = "platform-default"
        /** Placeholder: the TLS analyzer replaces it with the resolved stack (platform or bundled:conscrypt@…). */
        public const val TLS_STACK: String = "jsse"
        private const val STRING = "Ljava/lang/String;"
        private const val MAX_CHAIN = 64
        /** RSA keys below this size are weak (`WEAK-RSA-LT2048`). */
        private const val RSA_WEAK_BELOW = 2048
        private val PARAM_TYPE = Regex("\\[*(?:L[^;]+;|[ZBSCIJFDV])")
        private val OAEP = Regex("^OAEPWith(.+)AndMGF1Padding$", RegexOption.IGNORE_CASE)
        private val AES_NAME = Regex("^AES(_(128|192|256))?(/|$)")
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
