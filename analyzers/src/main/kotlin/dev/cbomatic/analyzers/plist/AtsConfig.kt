package dev.cbomatic.analyzers.plist

/** A value of the file, or why it is not determined. Both null: the file does not name it. */
internal data class Answer<out T>(val value: T?, val unknown: String? = null, val written: String? = null)

/** The lowest TLS version that App Transport Security (ATS) asks for. */
internal enum class TlsMin { NOT_ENFORCED, V1_0, V1_1, V1_2, V1_3 }

/** What holds from iOS [fromIos] up to, and without, [belowIos]. */
internal data class AtsRules(
    val fromIos: Int,
    val belowIos: Int?,
    val insecureHttp: Answer<Boolean>,
    val minTls: Answer<TlsMin>,
    val forwardSecrecy: Answer<Boolean>,
)

/**
 * Whether unqualified names, `.local` names and IP addresses are open without an exception domain. [NOT_EXCEPTED]: the
 * rules for other hosts hold for them.
 */
internal enum class LocalAccess { NOT_EXCEPTED, NAMES_AND_ADDRESSES, NAMES_ONLY }

/** The keys for every domain that is not under NSExceptionDomains, with the media, web view and local exceptions. */
internal data class GlobalRules(
    val rules: AtsRules,
    val media: Answer<Boolean>,
    val webContent: Answer<Boolean>,
    val localNetworking: Answer<LocalAccess>,
)

/**
 * [includesSubdomains] means names with one more label than [name], not deeper ones. With [problem] set, [rules] are
 * what the file writes, not what is in force.
 */
internal data class DomainException(
    val name: String,
    val includesSubdomains: Answer<Boolean>,
    val rules: List<AtsRules>,
    val problem: String?,
)

internal enum class PinGroup { CA, LEAF }

/** An identity that is no pin. Its text is not kept: it can be anything. */
internal data class BadPin(val group: PinGroup, val index: Int?, val reason: String)

/**
 * [caListed] and [leafListed] both true: one match in each group is needed. Pins hold from iOS 14;
 * [olderVersionsUnpinned]: the app also runs on versions that ignore them. [includesSubdomains] and [problem] as in
 * [DomainException].
 */
internal data class PinnedDomain(
    val name: String,
    val includesSubdomains: Answer<Boolean>,
    val caPins: List<String>,
    val leafPins: List<String>,
    val caListed: Boolean,
    val leafListed: Boolean,
    val badPins: List<BadPin>,
    val olderVersionsUnpinned: Answer<Boolean>,
    val problem: String?,
)

/**
 * [global] has one entry for each range of iOS versions that differs. [writtenArbitraryLoads] is
 * NSAllowsArbitraryLoads as the file has it, [overriddenBy] the keys present that make iOS 10 and later ignore it, and
 * [offBySdk] that the SDK the app is built with leaves ATS off, whatever the file says.
 */
internal data class AtsConfig(
    val global: List<GlobalRules>,
    val domains: List<DomainException>,
    val domainsUnknown: String?,
    val pins: List<PinnedDomain>,
    val pinsUnknown: String?,
    val writtenArbitraryLoads: Answer<Boolean> = Answer(null),
    val overriddenBy: List<String> = emptyList(),
    val offBySdk: Boolean = false,
)

/** The few keys of an Info.plist that may be shown. Nothing else leaves this package: a plist can hold API keys. */
internal data class AppPlist(
    val identifier: Answer<String>,
    val executable: Answer<String>,
    val shortVersion: Answer<String>,
    val version: Answer<String>,
    val minimumOsVersion: Answer<String>,
    val sdkName: Answer<String>,
    val ats: AtsConfig,
)

internal data class AppPlistResult(val app: AppPlist?, val error: PlistError?)
