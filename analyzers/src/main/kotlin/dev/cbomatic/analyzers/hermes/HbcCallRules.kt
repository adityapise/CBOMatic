package dev.cbomatic.analyzers.hermes

import dev.cbomatic.analyzers.dex.sinks.Args
import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.Location
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.SecretKeyFound
import dev.cbomatic.api.SecretValue
import dev.cbomatic.api.SecretValues
import dev.cbomatic.api.Usage
import java.util.Base64
import java.util.Locale

/**
 * What the calls into crypto-js, node-forge and jsencrypt say (board item H07). Only a call that [HbcLibraries.name] names
 * gives a finding, and only values that the call itself shows: all others are left out, which means "not determined". What
 * the libraries do is read from their sources, crypto-js 3.3.0 to 4.2.0, node-forge 1.3.1 to 1.6.0, jsencrypt 3.2.1 to
 * 3.5.4; the places are given below as `file:line` of 4.2.0, 1.4.0 and 3.5.4.
 */
internal class HbcCallRules(private val file: HbcFile, private val libraries: HbcLibraries, private val shown: String) {
    private val out = LinkedHashSet<RawFinding>()

    /** The hashes that a rule used. */
    private val used = HashSet<HbcLibraries.Place>()

    /**
     * Each call of the app into a library gives a finding, or is counted ([HbcLibraries.leaveOut]), or says nothing. [bare]
     * and [isBareLeft] are those of [HbcCandidates].
     */
    fun run(candidates: List<HbcCandidate>, bare: List<HbcCandidate> = emptyList(), isBareLeft: Boolean = false): List<RawFinding> {
        val seen = HashSet<HbcLibraries.Place>()
        // What a library calls in itself is no use by the app: it is not in the calls.
        for (candidate in candidates + bare) {
            val place = place(candidate.function, candidate.offset)
            val name = libraries.calls[place]?.name ?: continue
            seen += place
            if (libraries.isChanged(name) || !rule(Call(place, name, candidate.arguments, candidate.self))) leaveOut(place, name)
        }
        for ((place, call) in libraries.calls) {
            if (place in seen || place in used) continue
            val name = call.name
            if (libraries.isChanged(name)) {
                leaveOut(place, name)
            } else if (call.kind == HbcCallKind.CONSTRUCT && libraries.isHarmless(name)) {
                // `const j = b ? new JSEncrypt() : other`: its methods are not seen.
                if (place !in libraries.usedObjects) libraries.leaveOut(name.library, place)
            } else if (call.kind == HbcCallKind.CALL && name.library == "crypto-js" && name.names.singleOrNull() in HASHES + HMACS) {
                // Only the name says something, unless the key is a text: that is a candidate.
                cryptoJs(Call(place, name, null, null))
                if (isBareLeft && name.names[0] in HMACS) libraries.leaveOut(name.library, place)
            } else {
                leaveOut(place, name)
            }
        }
        return out.toList()
    }

    private fun placeName(function: Int): String = placeName(file.strings[file.functions[function].name].text(MAX_NAME + 1), function)

    private fun place(function: Int, offset: Int) = HbcLibraries.Place(function, HbcBody.HeldBy.CALL, offset)

    private fun leaveOut(place: HbcLibraries.Place, name: HbcLibraryName) {
        if (!libraries.isHarmless(name)) libraries.leaveOut(name.library, place)
    }

    /** False: there is no rule for [call], or it does not know enough. */
    private fun rule(call: Call): Boolean = when (call.name.library) {
        "crypto-js" -> cryptoJs(call)
        "node-forge" -> forge(call)
        else -> jsEncrypt(call)
    }

    private inner class Call(place: HbcLibraries.Place, val name: HbcLibraryName, val arguments: List<HbcArgument>?, val self: HbcSource?) {
        val names = name.names
        val function = place.function
        // Release bytecode has no line numbers: the function's name is what a developer can search for.
        val location = Location(shown, placeName(function), file.functions[function].offset.toLong() + place.index)

        /** What gets a part of the library, or the object the method is called on, may have changed it. */
        var confidence = if (libraries.isHandedOn(name) || self?.kind == HbcCallKind.CONSTRUCT && !self.isUntouched) Confidence.MEDIUM else Confidence.HIGH
            private set

        /** The call also uses [part]. */
        fun uses(part: HbcLibraryName) {
            if (libraries.isHandedOn(part)) confidence = Confidence.MEDIUM
        }

        /** Argument [i], null if it is not known. One that is not given is `undefined`. */
        fun argument(i: Int): HbcArgument? = arguments?.let { it.getOrNull(i) ?: NOT_GIVEN }

        fun add(api: String, algorithm: ArgValue, params: Map<String, String?>, flags: List<AlgFlag> = emptyList(), confidence: Confidence = this.confidence) {
            val known = params.filterValues { it != null }.mapValues<String, String?, ArgValue> { ArgValue.Const(it.value!!) }.toSortedMap()
            out += AlgorithmUse(location, OwnerHint.ScriptBundle(shown), Usage.CALLED, confidence, HermesAnalyzer.ID, api, algorithm, null, known, flags.sorted(), null)
        }

        /** A key that is in the code. Only its shape is kept ([Args.shape]). */
        fun addKey(api: String, algorithm: String, key: Constant?) {
            if (key == null || key.bytes == 0) return
            val shape = key.shape
            out += SecretKeyFound(
                location, OwnerHint.ScriptBundle(shown), Usage.CALLED, confidence, HermesAnalyzer.ID, algorithm, shape.secret, shape.sha256IfHighEntropy, api,
            )
        }

        /** What [value] is in the library this call goes to. */
        fun named(value: HbcValue?): List<String>? =
            value?.let { libraries.name(function, it) }?.takeIf { it.library == name.library }?.also(::uses)?.names
    }

    private class Constant(val bytes: Int, val shape: SecretValue)

    // ---- values ------------------------------------------------------------------------------------------------------

    private fun text(value: HbcValue?): String? =
        (value as? HbcValue.Text)?.let { file.strings[it.string] }?.takeIf { it.length <= MAX_TEXT }?.text()

    private fun whole(value: HbcValue?): Int? =
        (value as? HbcValue.Number)?.value?.takeIf { it >= 1 && it <= Int.MAX_VALUE && it == Math.floor(it) }?.toInt()

    private fun textKey(argument: HbcArgument?): Constant? =
        text(argument?.value)?.let { Constant(it.length, Args.shape(it, "Ljava/lang/String;")) }

    /** The bytes of `CryptoJS.enc.Hex.parse('...')`, as `enc.*.parse` of `core.js:429` and `enc-base64.js:87` read them. */
    private fun parsed(call: Call, argument: HbcArgument?): Constant? {
        val source = argument?.source?.takeIf { isUnchanged(call, it) } ?: return null
        val names = call.named(source.callee) ?: return null
        val text = text(source.arguments?.firstOrNull()?.value) ?: return null
        if (names.size != 3 || names[0] != "enc" || names[2] != "parse") return null
        val bytes = when (names[1]) {
            "Utf8" -> text.takeIf { Charsets.UTF_8.newEncoder().canEncode(it) }?.toByteArray(Charsets.UTF_8)
            "Latin1" -> text.takeIf { t -> t.all { it.code <= 0xff } }?.toByteArray(Charsets.ISO_8859_1)
            "Hex" -> text.takeIf { it.length % 2 == 0 && HEX.matches(it) }?.lowercase()?.let(Args::hexBytes)
            "Base64" -> text.takeIf { BASE64.matches(it) }?.let {
                try {
                    Base64.getDecoder().decode(it)
                } catch (_: IllegalArgumentException) {
                    null
                }
            }
            else -> null
        } ?: return null
        return Constant(bytes.size, SecretValues.fromBytes(bytes)).also { bytes.fill(0) }
    }

    /** Only calls of the library itself get the value, and none of its methods that could change it is called. */
    private fun isUnchanged(call: Call, source: HbcSource): Boolean =
        source.isUntouched && (source.methods - "toString").isEmpty() && source.readers.all { call.named(it) != null }

    /** Whether [argument] is certainly a `WordArray`: a function of crypto-js that always gives one made it. */
    private fun isWords(call: Call, argument: HbcArgument?): Boolean {
        val names = call.named(argument?.source?.callee) ?: return false
        return names.size == 3 && names[0] == "enc" && names[2] == "parse" ||
            names.size == 1 && (names[0] in HASHES || names[0] in HMACS || names[0] == "PBKDF2")
    }

    // ---- crypto-js ---------------------------------------------------------------------------------------------------

    private fun cryptoJs(call: Call): Boolean {
        val first = call.names.firstOrNull() ?: return false
        val api = "CryptoJS." + call.names.joinToString(".")
        when {
            call.names.size == 2 && first in CIPHERS && call.names[1] in listOf("encrypt", "decrypt") -> cipher(call, api, CIPHERS.getValue(first))
            call.names.size != 1 -> return false
            first in HASHES -> call.add(api, ArgValue.Const(first), emptyMap())
            first in HMACS -> {
                call.add(api, ArgValue.Const(first), emptyMap())
                val key = call.argument(1)
                call.addKey(api, first, textKey(key) ?: parsed(call, key))
            }
            first == "PBKDF2" -> pbkdf2(call, api)
            else -> return false
        }
        return true
    }

    /** A cipher of crypto-js. [passphraseBits]: `keySize` of the cipher, which a key as text is made to. */
    private class Cipher(val algorithm: String, val passphraseBits: Int, val blockBits: Int)

    /** `encrypt(message, key, cfg)`, `cipher-core.js:200`. */
    private fun cipher(call: Call, api: String, cipher: Cipher) {
        val key = call.argument(1)
        val cfg = options(call.argument(2))
        val isPassphrase = key?.value is HbcValue.Text
        val constant = if (isPassphrase) textKey(key) else parsed(call, key)
        // `kdf` can be any function; `hasher` (since 4.2.0) replaces MD5. `evpkdf.js:38`: MD5, one round.
        val isDefaultKdf = isPassphrase && cfg.isWithout("kdf")
        val bits = if (isPassphrase) cipher.passphraseBits.takeIf { isDefaultKdf } else constant?.let { it.bytes * 8 }
        val isBlock = cipher.blockBits > 0
        // `cipher-core.js:453`: CBC and Pkcs7.
        val mode = if (isBlock) option(call, cfg, "mode", "CBC", MODE_PARTS) else null
        val padding = if (isBlock) option(call, cfg, "padding", "Pkcs7", listOf("pad", "unpad")) else null
        val flags = buildList {
            if (isDefaultKdf && cfg.isWithout("hasher")) add(AlgFlag.PASSPHRASE_MD5_KDF)
            // With a key as text the IV comes from the text, and `iv` is not used.
            if (mode != null && mode != "ECB" && isWords(call, key) && parsed(call, cfg.known?.fields?.get("iv")) != null) add(AlgFlag.CONST_IV)
        }
        val params = mapOf(
            "functions" to call.names[1],
            "keySize" to bits?.let { size(cipher.algorithm, it) }?.toString(),
            // Both feed back a whole block: `mode-cfb.js:51`.
            "mode" to if (mode == "CFB") "CFB${cipher.blockBits}" else mode,
            "padding" to padding?.let { if (it == "NoPadding") it else "${it}Padding" },
        )
        call.add(api, ArgValue.Const(cipher.algorithm), params, flags)
        call.addKey(api, cipher.algorithm, constant)
    }

    /** The key size as our reports give it, if a key of so many bits is one of the cipher; null if it is not. */
    private fun size(algorithm: String, bits: Int): Int? = when (algorithm) {
        "AES" -> bits.takeIf { it == 128 || it == 192 || it == 256 }
        // Two keys, or three; 3.3.0 does not take two (`tripledes.js:725`).
        "DESede" -> if (bits == 128 && "3.3.0" !in libraries.versions("crypto-js")) 112 else if (bits == 192) 168 else null
        "DES" -> null
        "Rabbit" -> bits.takeIf { it == 128 }
        else -> bits
    }

    /** What the last argument sets. */
    private class Options(val known: HbcOptions?, val isNone: Boolean) {
        /** Certainly nothing is set for [name]. */
        fun isWithout(name: String): Boolean = isNone || known != null && known.complete && name !in known.fields
    }

    /** `Base.extend(undefined)` and `(null)` change nothing: `core.js:137`. */
    private fun options(argument: HbcArgument?): Options =
        Options(argument?.options, argument != null && (argument.value == HbcValue.Undefined || argument.value == HbcValue.Null))

    /** `CryptoJS.mode.ECB` in the options is `ECB`; without it [default], unless the app changed that. */
    private fun option(call: Call, cfg: Options, name: String, default: String, parts: List<String>): String? {
        val folder = if (name == "padding") "pad" else name
        val value = if (cfg.isWithout(name)) default else {
            val names = call.named(cfg.known?.fields?.get(name)?.value) ?: return null
            names[1].takeIf { names.size == 2 && names[0] == folder } ?: return null
        }
        call.uses(HbcLibraryName(call.name.library, listOf(folder, value)))
        return value.takeIf { parts.none { libraries.isChanged(HbcLibraryName(call.name.library, listOf(folder, value) + it.split('.'))) } }
    }

    /** `PBKDF2(password, salt, cfg)`. The defaults are others since 4.2.0 (`pbkdf2.js:37`), so none is taken from there. */
    private fun pbkdf2(call: Call, api: String) {
        val cfg = options(call.argument(2)).known
        val hasher = call.named(cfg?.fields?.get("hasher")?.value)?.takeIf { it.size == 2 && it[0] == "algo" }?.get(1)?.takeIf { it in HASHES }
        derived(call, api, hasher, whole(cfg?.fields?.get("iterations")?.value))
    }

    private fun derived(call: Call, api: String, hash: String?, rounds: Int?) {
        val isConstant = text(call.argument(0)?.value) != null || call.name.library == "crypto-js" && parsed(call, call.argument(0)) != null
        call.add(
            api, ArgValue.Const(if (hash == null) "PBKDF2" else "PBKDF2WithHmac$hash"), mapOf("iterations" to rounds?.toString()),
            if (isConstant) listOf(AlgFlag.KDF_INPUT_CONST) else emptyList(),
        )
    }

    // ---- node-forge --------------------------------------------------------------------------------------------------

    private fun forge(call: Call): Boolean {
        val names = call.names
        val api = "forge." + names.joinToString(".")
        when (names.lastOrNull()) {
            "createCipher", "createDecipher" ->
                if (names.size == 2 && names[0] == "cipher") return forgeCipher(call, api, names[1] == "createCipher")
            "generateKeyPair" -> if (names.dropLast(1) == listOf("pki", "rsa") || names.dropLast(1) == listOf("rsa")) {
                call.add("forge.pki.rsa.generateKeyPair", ArgValue.Const("RSA"), mapOf("keySize" to forgeBits(call)?.toString()))
                return true
            }
            "pbkdf2" -> if (names.size == 1 || names == listOf("pkcs5", "pbkdf2")) {
                derived(call, "forge.pkcs5.pbkdf2", forgeHash(call), whole(call.argument(2)?.value))
                return true
            }
        }
        return false
    }

    /**
     * `createCipher(algorithm, key)`, `cipher.js:29`. The padding is chosen later, in `finish(pad)`. `DES-CBC` is Triple-DES
     * with a key of more than 8 bytes (`des.js:255`): with a key that is not known, neither is claimed.
     */
    private fun forgeCipher(call: Call, api: String, encrypts: Boolean): Boolean {
        val functions = "functions" to if (encrypts) "encrypt" else "decrypt"
        val value = call.argument(0)?.value
        val text = text(value)?.uppercase(Locale.ROOT)
        if (text == null) {
            // An object is an algorithm of the app's own.
            if (value is HbcValue.Made) return false
            call.add(api, ArgValue.Runtime, mapOf(functions), confidence = Confidence.LOW)
            return true
        }
        // Others throw: `aes.js:254`, `des.js:200`.
        val (cipher, mode) = FORGE_CIPHER.matchEntire(text)?.destructured ?: return true
        if (cipher != "AES" && mode == "GCM") return true
        val key = textKey(call.argument(1))
        if (cipher == "DES" && key == null) {
            call.add(api, ArgValue.Const(DES_OR_3DES), mapOf(functions), confidence = Confidence.LOW)
            return true
        }
        // It throws: `des.js:184`.
        if (cipher == "3DES" && key != null && key.bytes != TRIPLE_DES_BYTES) return true
        val algorithm = if (cipher == "3DES" || cipher == "DES" && key!!.bytes > DES_BYTES) "DESede" else cipher
        val bits = key?.let { if (algorithm == "DESede") TRIPLE_DES_BITS.takeIf { _ -> it.bytes == TRIPLE_DES_BYTES } else size(algorithm, it.bytes * 8) }
        val block = if (cipher == "AES") 128 else 64
        val params = mapOf(functions, "keySize" to bits?.toString(), "mode" to if (mode == "CFB") "CFB$block" else mode)
        call.add(api, ArgValue.Const(algorithm), params)
        call.addKey(api, algorithm, key)
        return true
    }

    /** `generateKeyPair([bits], [e], [options], [callback])`, `rsa.js:881`: `options.bits || 2048`. */
    private fun forgeBits(call: Call): Int? {
        val arguments = call.arguments ?: return null
        val first = arguments.firstOrNull() ?: return FORGE_BITS
        whole(first.value)?.let { return it }
        if (arguments.size > 2) return null
        if (first.value is HbcValue.Closure) return if (arguments.size == 1) FORGE_BITS else null
        val options = first.options ?: return null
        val bits = options.fields["bits"] ?: return if (options.complete) FORGE_BITS else null
        return if (bits.value == HbcValue.Undefined || bits.value == HbcValue.Null) FORGE_BITS else whole(bits.value)
    }

    /** `pbkdf2(p, s, c, dkLen, [md], [callback])`: the name of a hash or what `forge.md.sha256.create()` gives. */
    private fun forgeHash(call: Call): String? {
        val md = call.argument(4) ?: return null
        text(md.value)?.let { return FORGE_HASHES[it] }
        val names = call.named(md.source?.callee)?.takeIf { it.size == 3 && it[0] == "md" && it[2] == "create" } ?: return null
        return FORGE_HASHES[names[1]]?.also { used += place(call.function, (md.value as HbcValue.Result).offset) }
    }

    // ---- jsencrypt ---------------------------------------------------------------------------------------------------

    private fun jsEncrypt(call: Call): Boolean {
        if (call.names.size != 2 || call.names[0] != "JSEncrypt") return false
        // All methods get their key there.
        if (listOf("getKey", "setKey").any { libraries.isChanged(HbcLibraryName(call.name.library, listOf("JSEncrypt", it))) }) return false
        val method = call.names[1]
        val api = "JSEncrypt.$method"
        when (method) {
            // `rsa.js:160`: PKCS#1 v1.5. `JSEncrypt.js:110`: OAEP with SHA-256, also in MGF1 (`rsa.js:88`).
            "encrypt" -> call.add(api, ArgValue.Const("RSA"), mapOf("functions" to "encrypt", "padding" to "PKCS1Padding"))
            "encryptOAEP" -> if ("3.5.4" in libraries.versions("jsencrypt")) {
                val params = mapOf("functions" to "encrypt", "padding" to "OAEPWithSHA-256AndMGF1Padding", "mgfDigest" to "SHA-256")
                call.add(api, ArgValue.Const("RSA"), params)
            }
            in KEY_GETTERS -> {
                val bits = newKeyBits(call) ?: return hasKey(call)
                call.add(api, ArgValue.Const("RSA"), mapOf("keySize" to bits.toString()))
            }
            else -> return false
        }
        return true
    }

    /** A key was given to the object, so that this makes none. */
    private fun hasKey(call: Call): Boolean =
        call.self?.let { made -> made.methods.any { it.startsWith("set") } || made.arguments?.firstOrNull()?.options?.fields?.containsKey("key") == true } == true

    /**
     * The size of the key that `getPublicKey()` and the like make if none was set (`JSEncrypt.js:201`): `default_key_size`, or
     * 1024 (`JSEncrypt.js:22`). Null if one may have been set.
     */
    private fun newKeyBits(call: Call): Int? {
        val made = call.self ?: return null
        if (made.kind != HbcCallKind.CONSTRUCT || !made.isUntouched || made.readers.isNotEmpty() || !METHODS.containsAll(made.methods)) return null
        val arguments = made.arguments ?: return null
        val options = arguments.firstOrNull() ?: return JSENCRYPT_BITS
        if (options.value == HbcValue.Undefined) return JSENCRYPT_BITS
        val known = options.options?.takeIf { it.complete && "key" !in it.fields } ?: return null
        val bits = known.fields["default_key_size"]?.value ?: return JSENCRYPT_BITS
        return whole(bits) ?: text(bits)?.takeIf { DIGITS.matches(it) }?.toInt()
    }

    companion object {
        /** Characters of a function name that a place keeps. */
        const val MAX_NAME = 100

        /**
         * `lockCard (function 412)`, or `function 412` without a name. The name is the file's: at most [MAX_NAME]
         * characters are kept, and no `;`, so that no reader of places takes it for a class (`Lcom/x;->`).
         */
        fun placeName(name: String, function: Int): String {
            var end = minOf(name.length, MAX_NAME)
            if (end < name.length && name[end - 1].isHighSurrogate()) end--
            val kept = name.substring(0, end).replace(';', '?')
            return if (kept.isEmpty()) "function $function" else "$kept (function $function)"
        }

        private const val MAX_TEXT = 4096
        private const val FORGE_BITS = 2048
        private const val JSENCRYPT_BITS = 1024
        private const val DES_BYTES = 8

        /** No name of an algorithm: the report shows the text, with the algorithm as not known. */
        private const val DES_OR_3DES = "DES or 3DES"
        private const val TRIPLE_DES_BYTES = 24
        private const val TRIPLE_DES_BITS = 168
        private val NOT_GIVEN = HbcArgument(HbcValue.Undefined)
        private val HEX = Regex("[0-9a-fA-F]*")
        private val BASE64 = Regex("[A-Za-z0-9+/]*={0,2}")
        private val DIGITS = Regex("[1-9][0-9]{2,4}")
        private val FORGE_CIPHER = Regex("(AES|DES|3DES)-(ECB|CBC|CFB|OFB|CTR|GCM)")

        /** What runs of a mode. */
        private val MODE_PARTS = listOf("createEncryptor", "createDecryptor", "Encryptor.processBlock", "Decryptor.processBlock")

        /** `keySize` in `aes.js:217`, `tripledes.js:692`, `:758`, `rc4.js:60`, `blowfish.js:452`, `cipher-core.js:178` (Rabbit). */
        private val CIPHERS = mapOf(
            "AES" to Cipher("AES", 256, 128), "DES" to Cipher("DES", 64, 64), "TripleDES" to Cipher("DESede", 192, 64),
            "RC4" to Cipher("RC4", 256, 0), "RC4Drop" to Cipher("RC4", 256, 0), "Rabbit" to Cipher("Rabbit", 128, 0),
            "Blowfish" to Cipher("Blowfish", 128, 64),
        )

        /** Without SHA3: that of crypto-js pads like Keccak and not like the standard (`sha3.js:239`), and has no name here. */
        private val HASHES = setOf("MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512", "RIPEMD160")
        private val HMACS = HASHES.map { "Hmac$it" }.toSet()

        /** The names in `md.algorithms` (`sha1.js:15` and so on). */
        private val FORGE_HASHES = mapOf("md5" to "MD5", "sha1" to "SHA1", "sha256" to "SHA256", "sha384" to "SHA384", "sha512" to "SHA512")
        private val KEY_GETTERS = setOf("getKey", "getPublicKey", "getPublicKeyB64", "getPrivateKey", "getPrivateKeyB64")

        /** The methods of JSEncrypt that set no key. */
        private val METHODS = KEY_GETTERS + setOf("encrypt", "encryptOAEP", "decrypt", "sign", "signSha256", "verify", "verifySha256")

        /** The functions of crypto-js that get a key, an IV or a salt and only read it. */
        val READERS: Set<String> = setOf("encrypt", "decrypt", "PBKDF2") + HMACS

        /** The last names of all calls that are looked at. */
        val WANTED: Set<String> = READERS + HASHES + KEY_GETTERS + setOf("createCipher", "createDecipher", "generateKeyPair", "pbkdf2", "encryptOAEP")
    }
}
