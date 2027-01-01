package dev.cbomatic.analyzers.plist

import org.junit.jupiter.api.Test
import java.util.Base64
import java.util.zip.ZipInputStream
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class InfoPlistTest {
    private val yes = Answer(true)
    private val no = Answer(false)
    private val leaf = Base64.getEncoder().encodeToString(ByteArray(32))
    private val other = Base64.getEncoder().encodeToString(ByteArray(32) { 1 })

    private val notExcepted = Answer(LocalAccess.NOT_EXCEPTED)
    private val everyLocal = Answer(LocalAccess.NAMES_AND_ADDRESSES)
    private val localNames = Answer(LocalAccess.NAMES_ONLY)

    /** The entries of a list that does not say YES to local networking, from iOS [from] on. */
    private fun noLocalKey(from: Int, media: Answer<Boolean> = no, web: Answer<Boolean> = no) = listOf(
        GlobalRules(closed(from, 17), media, web, everyLocal),
        GlobalRules(closed(17), media, web, localNames),
    )

    private fun read(bytes: ByteArray): AppPlist {
        val result = InfoPlist.read(bytes)
        assertNull(result.error)
        return checkNotNull(result.app)
    }

    private fun app(vararg keys: Pair<String, Any>) = read(xml(xmlOf(mapOf(*keys))))

    private fun ats(minimum: String, vararg keys: Pair<String, Any>) =
        app("MinimumOSVersion" to minimum, "NSAppTransportSecurity" to mapOf(*keys)).ats

    private fun rules(from: Int, insecure: Boolean, tls: TlsMin, pfs: Boolean, below: Int? = null) =
        AtsRules(from, below, Answer(insecure), Answer(tls), Answer(pfs))

    private fun closed(from: Int, below: Int? = null) = rules(from, false, TlsMin.V1_2, true, below)
    private fun open(from: Int, below: Int? = null) = rules(from, true, TlsMin.NOT_ENFORCED, false, below)

    /** Rows P01 and P02 of fixtures/ios/ANSWERS.md, and no ATS key in the framework's list. */
    @Test
    fun `the six lists of our test apps`() {
        var seen = 0
        for (build in listOf("a", "b", "c")) {
            val minimum = if (build == "a") 13 else 15
            javaClass.getResourceAsStream("/macho/$build.ipa")!!.use { stream ->
                val zip = ZipInputStream(stream)
                while (true) {
                    val entry = zip.nextEntry ?: break
                    if (!entry.name.endsWith("Info.plist")) continue
                    seen++
                    val list = read(zip.readBytes())
                    val framework = "ProbeKit" in entry.name
                    assertEquals(if (framework) "org.example.cryptoprobe.probekit" else "org.example.cryptoprobe", list.identifier.value)
                    assertEquals(if (framework) "ProbeKit" else "CryptoProbe", list.executable.value)
                    assertEquals("1.0", list.shortVersion.value)
                    assertEquals("1", list.version.value)
                    assertEquals("$minimum.0", list.minimumOsVersion.value)
                    assertEquals(if (build == "c") "iphoneos27.1" else "iphoneos26.5", list.sdkName.value)
                    assertEquals(noLocalKey(minimum), list.ats.global)
                    if (framework) {
                        assertEquals(emptyList(), list.ats.domains)
                        assertEquals(emptyList(), list.ats.pins)
                        continue
                    }
                    assertEquals(
                        listOf(DomainException("legacy.example.com", no, listOf(rules(minimum, true, TlsMin.V1_0, true)), null)),
                        list.ats.domains,
                    )
                    assertEquals(
                        listOf(PinnedDomain("api.example.com", no, emptyList(), listOf(leaf), false, true, emptyList(), Answer(minimum < 14), null)),
                        list.ats.pins,
                    )
                }
            }
        }
        assertEquals(6, seen)
    }

    @Test
    fun `no ATS key at all`() {
        val list = app("MinimumOSVersion" to "15.0")
        assertEquals(AtsConfig(noLocalKey(15), emptyList(), null, emptyList(), null), list.ats)
        assertEquals(Answer<String>(null), list.identifier)
    }

    @Test
    fun `the general exception of LiveContainer does not count from iOS 10`() {
        for (suffix in listOf("bplist", "xml")) {
            val bytes = javaClass.getResourceAsStream("/plist/livecontainer.$suffix")!!.use { it.readBytes() }
            assertEquals(listOf(GlobalRules(closed(15), no, yes, everyLocal)), read(bytes).ats.global)
        }
        val keys = arrayOf<Pair<String, Any>>(
            "NSAllowsArbitraryLoads" to true, "NSAllowsArbitraryLoadsInWebContent" to true, "NSAllowsLocalNetworking" to true,
        )
        assertEquals(
            listOf(GlobalRules(open(9, 10), no, no, everyLocal), GlobalRules(closed(10), no, yes, everyLocal)),
            ats("9.0", *keys).global,
        )
        assertEquals(listOf(GlobalRules(closed(15), no, yes, everyLocal)), ats("15.0", *keys).global)
    }

    @Test
    fun `presence of another global key is enough, whatever its value`() {
        for (key in listOf("NSAllowsArbitraryLoadsForMedia", "NSAllowsArbitraryLoadsInWebContent", "NSAllowsLocalNetworking")) {
            for (value in listOf<Any>(false, "YES")) {
                val global = ats("12.0", "NSAllowsArbitraryLoads" to true, key to value).global
                assertEquals(listOf(closed(12, 17), closed(17)), global.map { it.rules }, "$key $value")
            }
        }
        assertEquals(listOf(GlobalRules(open(12), no, no, everyLocal)), ats("12.0", "NSAllowsArbitraryLoads" to true).global)
    }

    @Test
    fun `an unknown minimum version keeps both answers`() {
        val list = app("NSAppTransportSecurity" to mapOf("NSAllowsArbitraryLoads" to true, "NSAllowsLocalNetworking" to true))
        assertEquals(listOf(GlobalRules(open(9, 10), no, no, everyLocal), GlobalRules(closed(10), no, no, everyLocal)), list.ats.global)
    }

    @Test
    fun `without ATS local hosts are open even when the ATS key is broken`() {
        val rules = app("MinimumOSVersion" to "8.0", "DTSDKName" to "iphoneos8.4", "NSAppTransportSecurity" to "x").ats.global.single()
        assertEquals(LocalAccess.NAMES_AND_ADDRESSES, rules.localNetworking.value)
    }

    @Test
    fun `an app built with an SDK older than iOS 9 has no ATS`() {
        val list = app("MinimumOSVersion" to "8.0", "DTSDKName" to "iphoneos8.4")
        assertEquals(listOf(open(9)), list.ats.global.map { it.rules })
    }

    @Test
    fun `an exception domain ignores the global keys, also when it is empty`() {
        val config = ats(
            "15.0", "NSAllowsArbitraryLoads" to true,
            "NSExceptionDomains" to mapOf("example.com" to emptyMap<String, Any>()),
        )
        assertEquals(listOf(open(15)), config.global.map { it.rules })
        assertEquals(listOf(DomainException("example.com", no, listOf(closed(15)), null)), config.domains)
    }

    @Test
    fun `subdomains, TLS versions and forward secrecy`() {
        for ((name, tls) in listOf("TLSv1.0" to TlsMin.V1_0, "TLSv1.1" to TlsMin.V1_1, "TLSv1.2" to TlsMin.V1_2, "TLSv1.3" to TlsMin.V1_3)) {
            val entry = mapOf("NSIncludesSubdomains" to true, "NSExceptionMinimumTLSVersion" to name, "NSExceptionRequiresForwardSecrecy" to false)
            assertEquals(
                listOf(DomainException("example.com", yes, listOf(rules(15, false, tls, false)), null)),
                ats("15.0", "NSExceptionDomains" to mapOf("example.com" to entry)).domains,
            )
        }
    }

    @Test
    fun `a wrong type or an unknown TLS name is not determined`() {
        val config = ats(
            "15.0", "NSAllowsArbitraryLoads" to "YES",
            "NSExceptionDomains" to mapOf(
                "a.example.com" to mapOf("NSExceptionAllowsInsecureHTTPLoads" to "YES", "NSExceptionMinimumTLSVersion" to "TLSv9"),
                "b.example.com" to "yes",
                "c.example.com" to mapOf("NSThirdPartyExceptionAllowsInsecureHTTPLoads" to true),
            ),
        )
        val global = config.global.first().rules
        for (answer in listOf(global.insecureHttp, global.minTls, global.forwardSecrecy)) {
            assertNull(answer.value)
            assertEquals("NSAllowsArbitraryLoads is not a boolean", answer.unknown)
        }
        val (a, b, c) = config.domains.map { it.rules.single() }
        assertEquals(Answer<Boolean>(null, "NSExceptionAllowsInsecureHTTPLoads is not a boolean"), a.insecureHttp)
        assertEquals(Answer<TlsMin>(null, "unknown TLS version name", "TLSv9"), a.minTls)
        assertEquals(yes, a.forwardSecrecy)
        assertEquals("the domain's entry is not a dictionary", b.insecureHttp.unknown)
        assertEquals("the domain's entry is not a dictionary", b.minTls.unknown)
        assertEquals("an older key without an Apple page", c.insecureHttp.unknown)
        assertEquals(Answer(TlsMin.V1_2), c.minTls)
    }

    @Test
    fun `parts that are no dictionary or are there twice`() {
        val wrong = app("NSAppTransportSecurity" to "none").ats
        assertNotNull(wrong.global.single().rules.insecureHttp.unknown)
        assertNotNull(wrong.global.single().media.unknown)
        assertEquals("NSAppTransportSecurity is not a dictionary", wrong.domainsUnknown)
        assertEquals("NSAppTransportSecurity is not a dictionary", wrong.pinsUnknown)
        val inner = ats("15.0", "NSExceptionDomains" to listOf("example.com"), "NSPinnedDomains" to true)
        assertEquals("NSExceptionDomains is not a dictionary", inner.domainsUnknown)
        assertEquals("NSPinnedDomains is not a dictionary", inner.pinsUnknown)
        val twice = read(
            xml(
                "<dict><key>NSAppTransportSecurity</key><dict/><key>NSAppTransportSecurity</key><dict/>" +
                    "<key>MinimumOSVersion</key><string>9.0</string><key>MinimumOSVersion</key><string>15.0</string></dict>",
            ),
        )
        assertEquals("NSAppTransportSecurity is there twice", twice.ats.global.first().rules.insecureHttp.unknown)
        assertEquals("MinimumOSVersion is there twice", twice.minimumOsVersion.unknown)
        assertEquals(9, twice.ats.global.first().rules.fromIos)
    }

    @Test
    fun `names that Apple does not support, and IP addresses before iOS 17`() {
        val names = listOf("*.example.com", "example.com:443", "Example.com", "example.com.", "10.0.0.1", "2001:db8:12::/48")
        val domains = ats("15.0", "NSExceptionDomains" to names.associateWith { emptyMap<String, Any>() }).domains.associateBy { it.name }
        assertEquals("wildcards are not supported", domains.getValue("*.example.com").problem)
        assertEquals("a port number is not allowed", domains.getValue("example.com:443").problem)
        assertEquals("upper case letters", domains.getValue("Example.com").problem)
        assertNull(domains.getValue("example.com.").problem)
        for (ip in listOf("10.0.0.1", "2001:db8:12::/48")) {
            val entry = domains.getValue(ip)
            assertNull(entry.problem)
            assertEquals(listOf(15 to 17, 17 to null), entry.rules.map { it.fromIos to it.belowIos })
            assertEquals("IP address exceptions need iOS 17", entry.rules[0].insecureHttp.unknown)
            assertEquals(closed(17), entry.rules[1])
        }
        assertEquals(listOf(closed(17)), ats("17.0", "NSExceptionDomains" to mapOf("10.0.0.1" to emptyMap<String, Any>())).domains.single().rules)
    }

    @Test
    fun `both pin groups, subdomains and bad pins`() {
        fun pin(value: Any) = mapOf("SPKI-SHA256-BASE64" to value)
        val secret = Base64.getEncoder().encodeToString(ByteArray(31))
        val config = ats(
            "12.0",
            "NSPinnedDomains" to mapOf(
                "example.com" to mapOf(
                    "NSIncludesSubdomains" to true,
                    "NSPinnedCAIdentities" to listOf(pin(leaf), pin(secret), pin("not base64 !"), pin(true), "text", emptyMap<String, Any>()),
                    "NSPinnedLeafIdentities" to listOf(pin(other)),
                ),
                "none.example.com" to emptyMap<String, Any>(),
                "odd.example.com" to mapOf("NSPinnedLeafIdentities" to "x"),
            ),
        )
        val (both, none, odd) = config.pins
        assertEquals(listOf(leaf), both.caPins)
        assertEquals(listOf(other), both.leafPins)
        assertTrue(both.caListed && both.leafListed)
        assertEquals(yes, both.olderVersionsUnpinned)
        assertEquals(yes, both.includesSubdomains)
        assertEquals(
            listOf(1 to "not base64 of 32 bytes", 2 to "not base64 of 32 bytes", 3 to "not a text", 4 to "not a dictionary", 5 to "no SPKI-SHA256-BASE64"),
            both.badPins.map { it.index to it.reason },
        )
        assertTrue(secret !in config.toString(), "a bad pin's text is not kept")
        assertEquals("no identities", none.problem)
        assertEquals(listOf(BadPin(PinGroup.LEAF, null, "not an array")), odd.badPins)
    }

    @Test
    fun `without the local networking key, local hosts are open up to iOS 16`() {
        for (keys in listOf(emptyArray<Pair<String, Any>>(), arrayOf<Pair<String, Any>>("NSAllowsLocalNetworking" to false))) {
            assertEquals(
                listOf(
                    GlobalRules(closed(9, 10), no, no, notExcepted),
                    GlobalRules(closed(10, 17), no, no, everyLocal),
                    GlobalRules(closed(17), no, no, localNames),
                ),
                ats("9.0", *keys).global,
            )
            assertEquals(noLocalKey(15), ats("15.0", *keys).global)
            assertEquals(listOf(GlobalRules(closed(17), no, no, localNames)), ats("17.0", *keys).global)
        }
        assertEquals(listOf(GlobalRules(closed(17), no, no, everyLocal)), ats("17.0", "NSAllowsLocalNetworking" to true).global)
        val wrong = ats("15.0", "NSAllowsLocalNetworking" to "YES").global
        assertEquals(listOf(everyLocal, Answer(null, "NSAllowsLocalNetworking is not a boolean")), wrong.map { it.localNetworking })
    }

    @Test
    fun `why the general answer is what it is stays readable`() {
        val container = ats("15.0", "NSAllowsArbitraryLoads" to true, "NSAllowsLocalNetworking" to true, "NSAllowsArbitraryLoadsInWebContent" to true)
        assertEquals(yes, container.writtenArbitraryLoads)
        assertEquals(listOf("NSAllowsArbitraryLoadsInWebContent", "NSAllowsLocalNetworking"), container.overriddenBy)
        assertEquals(false, container.offBySdk)
        val plain = ats("15.0")
        assertEquals(Answer<Boolean>(null), plain.writtenArbitraryLoads)
        assertEquals(emptyList(), plain.overriddenBy)
        val old = app("MinimumOSVersion" to "8.0", "DTSDKName" to "iphoneos8.4").ats
        assertTrue(old.offBySdk)
        assertEquals(Answer<Boolean>(null), old.writtenArbitraryLoads)
    }

    @Test
    fun `an unknown minimum version leaves pinning on older versions open`() {
        val pins = "NSPinnedDomains" to mapOf("example.com" to mapOf("NSPinnedLeafIdentities" to listOf(mapOf("SPKI-SHA256-BASE64" to leaf))))
        fun unpinned(list: AppPlist) = list.ats.pins.single().olderVersionsUnpinned
        assertEquals(Answer<Boolean>(null, "MinimumOSVersion is not known"), unpinned(app("NSAppTransportSecurity" to mapOf(pins))))
        assertEquals(yes, unpinned(app("MinimumOSVersion" to "8.0", "NSAppTransportSecurity" to mapOf(pins))))
        assertEquals(no, unpinned(app("MinimumOSVersion" to "14.0", "NSAppTransportSecurity" to mapOf(pins))))
    }

    @Test
    fun `a listed group without identities is reported`() {
        val pin = listOf(mapOf("SPKI-SHA256-BASE64" to leaf))
        val (one, two) = ats(
            "15.0",
            "NSPinnedDomains" to mapOf(
                "one.example.com" to mapOf("NSPinnedCAIdentities" to emptyList<Any>(), "NSPinnedLeafIdentities" to pin),
                "two.example.com" to mapOf("NSPinnedCAIdentities" to emptyList<Any>(), "NSPinnedLeafIdentities" to emptyList<Any>()),
            ),
        ).pins
        assertEquals("no identities", one.problem)
        assertEquals(listOf(BadPin(PinGroup.CA, null, "no identities")), one.badPins)
        assertEquals("no identities", two.problem)
        assertEquals(listOf(PinGroup.CA, PinGroup.LEAF), two.badPins.map { it.group })
    }

    @Test
    fun `pinning an IP address is not determined`() {
        val pin = mapOf("NSPinnedLeafIdentities" to listOf(mapOf("SPKI-SHA256-BASE64" to leaf)))
        val pins = ats("17.0", "NSPinnedDomains" to mapOf("10.0.0.1" to pin, "2001:db8::1" to pin)).pins
        assertEquals(List(2) { "not determined for IP addresses" }, pins.map { it.problem })
    }

    @Test
    fun `a platform variant of a key makes its answer not determined`() {
        val open = mapOf("NSAllowsArbitraryLoads" to true)
        for (suffix in listOf("~iphone", "~ipad", "-iphoneos", "-iphoneos~ipad")) {
            val why = "NSAppTransportSecurity has a platform variant"
            val config = app("MinimumOSVersion" to "15.0", "NSAppTransportSecurity$suffix" to open).ats
            for (global in config.global) assertEquals(Answer<Boolean>(null, why), global.rules.insecureHttp, suffix)
            assertEquals(why, config.domainsUnknown)
            assertEquals(why, config.pinsUnknown)
            val list = app("MinimumOSVersion" to "15.0", "MinimumOSVersion$suffix" to "17.0")
            assertEquals(Answer<String>(null, "MinimumOSVersion has a platform variant"), list.minimumOsVersion, suffix)
            assertEquals(9, list.ats.global.first().rules.fromIos)
        }
    }

    @Test
    fun `a parent domain with subdomains and a closer entry are both returned`() {
        val domains = ats(
            "15.0",
            "NSExceptionDomains" to mapOf(
                "example.com" to mapOf("NSIncludesSubdomains" to true),
                "api.example.com" to mapOf("NSExceptionAllowsInsecureHTTPLoads" to true),
            ),
        ).domains
        assertEquals(
            listOf(
                DomainException("example.com", yes, listOf(closed(15)), null),
                DomainException("api.example.com", no, listOf(rules(15, true, TlsMin.V1_2, true)), null),
            ),
            domains,
        )
    }

    @Test
    fun `no other key leaves the reader`() {
        val secret = "sk-0000-not-a-real-key"
        val result = InfoPlist.read(xml(xmlOf(mapOf("GMSApiKey" to secret, "CFBundleVersion" to 7))))
        assertTrue(secret !in result.toString())
        assertEquals("CFBundleVersion is not a text", result.app!!.version.unknown)
    }

    @Test
    fun `a list that is no dictionary, or cannot be read`() {
        assertEquals(AppPlistResult(null, PlistError.NOT_A_DICTIONARY), InfoPlist.read(xml("<array/>")))
        assertEquals(AppPlistResult(null, PlistError.UNKNOWN_FORMAT), InfoPlist.read("x".toByteArray()))
    }
}
