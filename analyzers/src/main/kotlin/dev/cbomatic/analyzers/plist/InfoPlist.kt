package dev.cbomatic.analyzers.plist

import java.util.Base64

/*
 * The App Transport Security (ATS) keys that are read, from Apple's pages, read on 31 Dec 2026. ATS covers Apple's URL
 * Loading System only, not the Network framework or CFNetwork (S). It is off for an app linked against an SDK before
 * iOS 9.0 (A). The answers here are for iOS 9 and later.
 *
 *   A  https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity
 *   S  https://developer.apple.com/documentation/security/preventing-insecure-network-connections
 *   The page of a key is A's address with the key's name, in lower case, in place of "nsapptransportsecurity"; for the
 *   keys marked * it is A's address, then "/" and that name.
 *
 * Global key                            default  overridden by                                              iOS
 * NSAllowsArbitraryLoads *              NO       from iOS 10, the next three: if one is present, whatever    9
 *                                                its value, this key counts as NO (A, and its own page);
 *                                                iOS 9 obeys this key and ignores the three.
 *                                                YES: HTTP allowed, no minimum TLS or forward secrecy.
 * NSAllowsArbitraryLoadsForMedia *      NO       AV Foundation only                                         10
 * NSAllowsArbitraryLoadsInWebContent *  NO       web views only                                             10
 * NSAllowsLocalNetworking *             NO       YES: unqualified names, .local names and IP addresses.     10
 *                                                NO: iOS 10 to 16 allow all three anyway, iOS 17 refuses
 *                                                IP addresses only; iOS 9 refuses all three.
 * NSExceptionDomains *                  none     a domain listed here ignores every global key, also with    9
 *                                                an empty dictionary
 * NSPinnedDomains *                     none     changes no other rule                                      14
 *
 * Domain key (under NSExceptionDomains) default  note                                                       iOS
 * NSIncludesSubdomains                  NO       one more label only; no effect for an IP address             9
 * NSExceptionAllowsInsecureHTTPLoads    NO       changes neither TLS nor forward secrecy                     9
 * NSExceptionMinimumTLSVersion          TLSv1.2  TLSv1.0, TLSv1.1, TLSv1.2 or TLSv1.3                        9
 * NSExceptionRequiresForwardSecrecy     YES      NO also removes the key length check                        9
 *
 * The global minimum is TLS 1.2 with forward secrecy (S). Names (NSExceptionDomains, the same for NSPinnedDomains):
 * lower case, no port, no wildcard, a trailing dot matches only a name with one. IP addresses and ranges under
 * NSExceptionDomains: iOS 17. The page of NSPinnedDomains points to these rules for a domain name; whether a pin
 * works for an IP address is not determined.
 *
 * Pin keys (under NSPinnedDomains): NSIncludesSubdomains; NSPinnedCAIdentities and NSPinnedLeafIdentities, arrays of
 * dictionaries with SPKI-SHA256-BASE64, the base64 SHA-256 of the SubjectPublicKeyInfo. With both arrays, one match in
 * each is needed. Pages nspinneddomains, nspinnedcaidentities, nspinnedleafidentities.
 *
 * Not read: NSRequiresNIAPTLSPackageVersion and NSExceptionRequiresNIAPTLSPackageVersion (iOS 26.4), which only
 * tighten the TLS rules. A top-level key can have variants for one platform or device (name~iphone, name-iphoneos);
 * iOS then takes the variant, so the answer of a key with one is not determined. Page
 * bundleresources/managing-your-app-s-information-property-list.
 *
 * No Apple page was read for the older keys that begin NSTemporaryException or NSThirdPartyException: where one is
 * present, the answer it could change is not determined.
 */

/** Reads the few keys of an Info.plist. It looks nothing up and keeps no other key. */
internal object InfoPlist {
    fun read(bytes: ByteArray, limits: PlistLimits = PlistLimits()): AppPlistResult {
        val result = Plist.read(bytes, limits)
        val root = result.root ?: return AppPlistResult(null, result.error)
        if (root !is PValue.Dict) return AppPlistResult(null, PlistError.NOT_A_DICTIONARY)
        return AppPlistResult(app(root.entries), null)
    }

    private fun app(keys: Map<String, PValue>): AppPlist {
        val minimum = text(keys, "MinimumOSVersion")
        val sdk = text(keys, "DTSDKName")
        val lowest = minimum.value?.let { VERSION.matchEntire(it) }?.groupValues?.get(1)?.toInt()
        val shownMinimum =
            if (minimum.value != null && lowest == null) Answer(null, "MinimumOSVersion is not a version") else minimum
        val noAts = sdk.value?.let { SDK.find(it) }?.groupValues?.get(1)?.toInt()?.let { it < FIRST_ATS } == true
        // An unknown minimum counts as the first version with ATS, so both answers are kept.
        val from = maxOf(lowest ?: FIRST_ATS, FIRST_ATS)
        return AppPlist(
            text(keys, "CFBundleIdentifier"),
            text(keys, "CFBundleExecutable"),
            text(keys, "CFBundleShortVersionString"),
            text(keys, "CFBundleVersion"),
            shownMinimum,
            sdk,
            ats(keys, from, lowest != null, noAts),
        )
    }

    /** Why [key] is not determined when the list also has a variant of it, else null. */
    private fun variant(keys: Map<String, PValue>, key: String): String? =
        if (keys.keys.any { it.startsWith("$key~") || it.startsWith("$key-") }) "$key has a platform variant" else null

    private fun text(keys: Map<String, PValue>, key: String): Answer<String> = variant(keys, key)?.let { Answer(null, it) }
        ?: when (val v = keys[key]) {
        null -> Answer(null)
        is PValue.Text -> if (v.value.length <= MAX_TEXT) Answer(v.value) else Answer(null, "$key is too long")
        PValue.Twice -> Answer(null, "$key is there twice")
        else -> Answer(null, "$key is not a text")
    }

    private fun flag(keys: Map<String, PValue>, key: String, default: Boolean): Answer<Boolean> = when (val v = keys[key]) {
        null -> Answer(default)
        is PValue.Bool -> Answer(v.value)
        PValue.Twice -> Answer(null, "$key is there twice")
        else -> Answer(null, "$key is not a boolean")
    }

    /** The entries of the dictionary at [key]: none when absent, else why they are not known. */
    private fun dictionary(keys: Map<String, PValue>, key: String): Pair<Map<String, PValue>, String?> =
        when (val v = keys[key]) {
            null -> emptyMap<String, PValue>() to null
            is PValue.Dict -> v.entries to null
            PValue.Twice -> emptyMap<String, PValue>() to "$key is there twice"
            else -> emptyMap<String, PValue>() to "$key is not a dictionary"
        }

    private fun unknownRules(from: Int, below: Int?, why: String) =
        AtsRules(from, below, Answer(null, why), Answer(null, why), Answer(null, why))

    private fun openRules(from: Int, below: Int?) =
        AtsRules(from, below, Answer(true), Answer(TlsMin.NOT_ENFORCED), Answer(false))

    private fun ats(root: Map<String, PValue>, from: Int, fromKnown: Boolean, noAts: Boolean): AtsConfig {
        val (keys, broken) = variant(root, "NSAppTransportSecurity")
            ?.let { emptyMap<String, PValue>() to it }
            ?: dictionary(root, "NSAppTransportSecurity")
        if (broken != null) {
            val why = Answer<Boolean>(null, broken)
            val rules = if (noAts) openRules(from, null) else unknownRules(from, null, broken)
            val hosts = if (noAts) Answer(LocalAccess.NAMES_AND_ADDRESSES) else Answer(null, broken)
            val global = GlobalRules(rules, why, why, hosts)
            return AtsConfig(listOf(global), emptyList(), broken, emptyList(), broken, why, emptyList(), noAts)
        }
        val (domains, domainsUnknown) = dictionary(keys, "NSExceptionDomains")
        val (pins, pinsUnknown) = dictionary(keys, "NSPinnedDomains")
        val older: Answer<Boolean> =
            if (fromKnown) Answer(from < IOS_14) else Answer(null, "MinimumOSVersion is not known")
        return AtsConfig(
            global(keys, from, noAts),
            domains.map { (name, entry) -> domain(name, entry, from, noAts) },
            domainsUnknown,
            pins.map { (name, entry) -> pinned(name, entry, older) },
            pinsUnknown,
            if ("NSAllowsArbitraryLoads" in keys) flag(keys, "NSAllowsArbitraryLoads", false) else Answer(null),
            OVERRIDING.filter { it in keys },
            noAts,
        )
    }

    private fun global(keys: Map<String, PValue>, from: Int, noAts: Boolean): List<GlobalRules> {
        val arbitrary = flag(keys, "NSAllowsArbitraryLoads", false)
        val overridden = OVERRIDING.any { it in keys }
        val media = flag(keys, "NSAllowsArbitraryLoadsForMedia", false)
        val web = flag(keys, "NSAllowsArbitraryLoadsInWebContent", false)
        val local = flag(keys, "NSAllowsLocalNetworking", false)
        val no = Answer(false)

        fun entry(ios: Int, below: Int?): GlobalRules {
            val loads = if (ios >= IOS_10 && overridden) no else arbitrary
            val rules = when {
                noAts || loads.value == true -> openRules(ios, below)
                loads.value == false -> AtsRules(ios, below, Answer(false), Answer(TlsMin.V1_2), Answer(true))
                else -> unknownRules(ios, below, checkNotNull(loads.unknown))
            }
            val hosts: Answer<LocalAccess> = when {
                noAts || loads.value == true -> Answer(LocalAccess.NAMES_AND_ADDRESSES)
                ios < IOS_10 ->
                    if (loads.value == false) Answer(LocalAccess.NOT_EXCEPTED) else Answer(null, loads.unknown)
                // iOS 10 to 16 allow them with the key or without it.
                local.value == true || ios < IOS_17 -> Answer(LocalAccess.NAMES_AND_ADDRESSES)
                local.value == false && loads.value == false -> Answer(LocalAccess.NAMES_ONLY)
                else -> Answer(null, local.unknown ?: loads.unknown)
            }
            return if (ios < IOS_10) {
                GlobalRules(rules, no, no, hosts)
            } else {
                GlobalRules(rules, media, web, hosts)
            }
        }

        // One entry for each range of versions; a range that says the same as the one before it is joined to it.
        val starts = listOf(from) + listOf(IOS_10, IOS_17).filter { it > from }
        val out = ArrayList<GlobalRules>()
        for ((i, start) in starts.withIndex()) {
            val next = entry(start, starts.getOrNull(i + 1))
            val last = out.lastOrNull()
            if (last != null && last == next.copy(rules = next.rules.copy(fromIos = last.rules.fromIos, belowIos = start))) {
                out[out.lastIndex] = last.copy(rules = last.rules.copy(belowIos = next.rules.belowIos))
            } else {
                out.add(next)
            }
        }
        return out
    }

    private fun isAddress(name: String) = name.length <= 64 && (IPV4.matches(name) || IPV6.matches(name))

    private fun nameProblem(name: String): String? = when {
        name.length > MAX_NAME -> "not a domain name"
        '*' in name -> "wildcards are not supported"
        isAddress(name) -> null
        PORT.matches(name) -> "a port number is not allowed"
        name.any { it.isWhitespace() || it == '/' || it == ':' } -> "not a domain name"
        name.any { it.isUpperCase() } -> "upper case letters"
        else -> null
    }

    private fun domain(name: String, entry: PValue, from: Int, noAts: Boolean): DomainException {
        val keys = (entry as? PValue.Dict)?.entries
        val broken = when {
            keys != null -> null
            entry == PValue.Twice -> "the domain is there twice"
            else -> "the domain's entry is not a dictionary"
        }
        val address = isAddress(name)
        val subdomains: Answer<Boolean> = when {
            keys == null -> Answer(null, broken)
            address -> Answer(false)
            else -> flag(keys, "NSIncludesSubdomains", false)
        }
        val since = if (address) maxOf(from, IOS_17) else from
        val own = when {
            noAts -> openRules(since, null)
            keys == null -> unknownRules(since, null, checkNotNull(broken))
            else -> AtsRules(
                since,
                null,
                unlessOld(keys, "AllowsInsecureHTTPLoads", flag(keys, "NSExceptionAllowsInsecureHTTPLoads", false)),
                unlessOld(keys, "MinimumTLSVersion", tls(keys)),
                unlessOld(keys, "RequiresForwardSecrecy", flag(keys, "NSExceptionRequiresForwardSecrecy", true)),
            )
        }
        val rules = if (since > from) {
            val before =
                if (noAts) openRules(from, since) else unknownRules(from, since, "IP address exceptions need iOS 17")
            listOf(before, own)
        } else {
            listOf(own)
        }
        return DomainException(name.take(MAX_NAME), subdomains, rules, nameProblem(name))
    }

    private fun <T> unlessOld(keys: Map<String, PValue>, ending: String, answer: Answer<T>): Answer<T> =
        if ("NSTemporaryException$ending" in keys || "NSThirdPartyException$ending" in keys) {
            Answer(null, "an older key without an Apple page")
        } else {
            answer
        }

    private fun tls(keys: Map<String, PValue>): Answer<TlsMin> {
        val key = "NSExceptionMinimumTLSVersion"
        return when (val v = keys[key]) {
            null -> Answer(TlsMin.V1_2)
            is PValue.Text -> TLS_NAMES[v.value]?.let { Answer(it) }
                ?: Answer(null, "unknown TLS version name", v.value.take(MAX_WRITTEN))
            PValue.Twice -> Answer(null, "$key is there twice")
            else -> Answer(null, "$key is not a text")
        }
    }

    private fun pinned(name: String, entry: PValue, older: Answer<Boolean>): PinnedDomain {
        val keys = (entry as? PValue.Dict)?.entries.orEmpty()
        val broken = when (entry) {
            is PValue.Dict -> null
            PValue.Twice -> "the domain is there twice"
            else -> "the domain's entry is not a dictionary"
        }
        val bad = ArrayList<BadPin>()
        val ca = pins(keys["NSPinnedCAIdentities"], PinGroup.CA, bad)
        val leaf = pins(keys["NSPinnedLeafIdentities"], PinGroup.LEAF, bad)
        val caListed = "NSPinnedCAIdentities" in keys
        val leafListed = "NSPinnedLeafIdentities" in keys
        val empty = bad.any { it.reason == "no identities" }
        return PinnedDomain(
            name.take(MAX_NAME),
            if (broken == null) flag(keys, "NSIncludesSubdomains", false) else Answer(null, broken),
            ca,
            leaf,
            caListed,
            leafListed,
            bad,
            older,
            broken ?: nameProblem(name) ?: when {
                isAddress(name) -> "not determined for IP addresses"
                empty || !(caListed || leafListed) -> "no identities"
                else -> null
            },
        )
    }

    private fun pins(value: PValue?, group: PinGroup, bad: MutableList<BadPin>): List<String> {
        if (value == null) return emptyList()
        if (value !is PValue.Items) {
            bad.add(BadPin(group, null, if (value == PValue.Twice) "there twice" else "not an array"))
            return emptyList()
        }
        if (value.items.isEmpty()) bad.add(BadPin(group, null, "no identities"))
        val good = ArrayList<String>()
        value.items.forEachIndexed { index, item ->
            val pin = (item as? PValue.Dict)?.entries?.get(SPKI)
            val problem = when {
                item !is PValue.Dict -> "not a dictionary"
                pin == null -> "no $SPKI"
                pin == PValue.Twice -> "there twice"
                pin !is PValue.Text -> "not a text"
                !isDigest(pin.value) -> "not base64 of 32 bytes"
                else -> null
            }
            if (problem == null) good.add((pin as PValue.Text).value) else bad.add(BadPin(group, index, problem))
        }
        return good
    }

    /** Whether [text] is 32 bytes in base64. The length is checked first: one long text can be listed very often. */
    private fun isDigest(text: String): Boolean = text.length <= 44 && try {
        Base64.getDecoder().decode(text).size == 32
    } catch (_: IllegalArgumentException) {
        false
    }

    private const val FIRST_ATS = 9
    private const val IOS_10 = 10
    private const val IOS_14 = 14
    private const val IOS_17 = 17
    private const val SPKI = "SPKI-SHA256-BASE64"
    private const val MAX_TEXT = 256
    private const val MAX_NAME = 253
    private const val MAX_WRITTEN = 16

    private val OVERRIDING =
        listOf("NSAllowsArbitraryLoadsForMedia", "NSAllowsArbitraryLoadsInWebContent", "NSAllowsLocalNetworking")
    private val TLS_NAMES =
        mapOf("TLSv1.0" to TlsMin.V1_0, "TLSv1.1" to TlsMin.V1_1, "TLSv1.2" to TlsMin.V1_2, "TLSv1.3" to TlsMin.V1_3)
    private val VERSION = Regex("""([0-9]{1,3})(?:\.[0-9]{1,5}){0,2}""")
    private val SDK = Regex("""^iphoneos([0-9]{1,3})""")
    private val IPV4 = Regex("""[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?""")
    private val IPV6 = Regex("""[0-9a-fA-F.]*:[0-9a-fA-F.]*:[0-9a-fA-F:.]*(/[0-9]{1,3})?""")
    private val PORT = Regex("""[^:]*:[0-9]*""")
}
