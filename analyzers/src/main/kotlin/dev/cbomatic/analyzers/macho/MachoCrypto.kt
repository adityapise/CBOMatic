package dev.cbomatic.analyzers.macho

import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.Location
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.Usage
import java.util.IdentityHashMap

/** How much of the calls was seen. Only with [READ] does "no call" mean that no direct call is there. */
public enum class MachoCodeState { READ, PARTIAL, ENCRYPTED, NOT_READ }

public enum class MachoCryptoRole {
    /** A function or a type of the table: a call to it is a finding. */
    API,

    /** A known step or helper, such as `CC_MD5_Update`: it proves nothing by itself. */
    HELPER,

    /** A constant or a type description. */
    DATA,

    /** A name of a crypto library that the table does not have. */
    NOT_IN_TABLE,
}

/** [calls] and [loads] are null when the code was not read: unknown is not zero. */
public data class MachoCryptoImport(val import: MachoImport, val role: MachoCryptoRole, val api: String?, val calls: Int?, val loads: Int?)

public class MachoCryptoResult internal constructor(
    /** By address. */
    public val findings: List<AlgorithmUse>,
    /** More than [findings] when there were too many. */
    public val findingCount: Long,
    /**
     * Places that are no finding because they only look up a CryptoKit type (`…Ma`), without another call into CryptoKit in
     * the same function. An API that has only such places keeps the first one as a finding, at LOW.
     */
    public val typeLookups: Long,
    /** In the order of the file. */
    public val imports: List<MachoCryptoImport>,
    /** APIs of the table that are linked and have no direct call, sorted; null when the code was not read. */
    public val withoutCall: List<String>?,
    /** False when there may be more imports, or when the library of one has no readable name: it is in no list here. */
    public val importsComplete: Boolean,
    public val code: MachoCodeState,
    public val slicesNotAnalysed: List<MachoSlice>,
)

/**
 * The crypto functions that a program calls, from its imports alone (I03e). A finding says that the program contains a
 * call, not that it runs. A name proves only what it says: all else is not determined.
 */
public object MachoCrypto {
    public const val ID: String = "macho-crypto"

    /** More findings than this are only counted. */
    public const val MAX_FINDINGS: Int = 10_000

    /** [shown] is the file as the report names it, [owner] whose code it is: null for an app and its extensions. */
    public fun read(file: MachoFile, shown: String, owner: OwnerHint?): MachoCryptoResult {
        val image = file.image
        val code = image?.code
        val imports = image?.imports.orEmpty()
        // By identity: the reader makes one object for each import, and a file can choose names with equal hash codes.
        val known = IdentityHashMap<MachoImport, Known>()
        val matches = LinkedHashMap<Pair<MachoApi, Confidence>, Match>()
        for (import in imports) known(import, matches)?.let { known[import] = it }

        // Functions that do more with CryptoKit than to look up a type.
        val cryptoKit = HashSet<Long>()
        for (use in code?.uses.orEmpty()) {
            val target = known[use.slot.import] ?: continue
            if (!use.kind.isCall) {
                target.loads++
                continue
            }
            target.calls++
            if (target.isCryptoKit && !target.isLookup) use.functionStart?.let(cryptoKit::add)
        }
        fun lookup(target: Known, use: MachoUse) = target.isLookup && use.functionStart !in cryptoKit

        for (use in code?.uses.orEmpty()) {
            val target = known[use.slot.import] ?: continue
            val match = target.match ?: continue
            if (use.kind.isCall && match.isNewPlace(use)) match.add(use, lookup(target, use))
        }
        val called = matches.values.filter { it.findings > 0 }
        val count = called.sumOf { it.findings }
        // Each match keeps its first call, whatever else is dropped.
        var spare = MAX_FINDINGS - called.size
        val findings = ArrayList<AlgorithmUse>(minOf(count, MAX_FINDINGS.toLong()).toInt())
        matches.values.forEach { it.restart() }
        for (use in code?.uses.orEmpty()) {
            val target = known[use.slot.import] ?: continue
            val match = target.match ?: continue
            if (!use.kind.isCall || !match.isNewPlace(use)) continue
            if (use === match.first || !lookup(target, use) && spare-- > 0) findings += match.finding(use, shown, owner)
        }
        return MachoCryptoResult(
            findings,
            count,
            matches.values.sumOf { it.lookups },
            imports.mapNotNull { import ->
                known[import]?.let { MachoCryptoImport(import, it.role, it.match?.row?.api, it.calls.takeIf { code != null }, it.loads.takeIf { code != null }) }
            },
            if (code == null) null else (matches.values.map { it.row.api } - called.map { it.row.api }.toSet()).distinct().sorted(),
            image?.importsComplete == true && imports.none { it.ordinal > 0 && it.library == null },
            when {
                code != null -> if (code.complete && code.unresolvedCalls == 0) MachoCodeState.READ else MachoCodeState.PARTIAL
                image?.encrypted != null -> MachoCodeState.ENCRYPTED
                else -> MachoCodeState.NOT_READ
            },
            file.slices.filter { !it.analysed },
        )
    }

    private fun known(import: MachoImport, matches: MutableMap<Pair<MachoApi, Confidence>, Match>): Known? {
        val library = import.library?.let(MachoLibrary::of)
        // A flat import may come from any library: only the name speaks.
        if (library == null && import.ordinal != MachoImport.FLAT) return null
        fun known(role: MachoCryptoRole, match: Match? = null) =
            Known(role, match, library == MachoLibrary.CRYPTOKIT || library == null && MachoApis.isSwift(import.name), MachoApis.isTypeLookup(import.name))
        if (MachoApis.isData(import.name)) return library?.let { known(MachoCryptoRole.DATA) }
        val row = MachoApis.row(import.name, library)
        return when {
            row != null -> {
                val confidence = if (library == null) Confidence.LOW else Confidence.MEDIUM
                known(MachoCryptoRole.API, matches.getOrPut(row to confidence) { Match(row, confidence) })
            }
            library == null -> null
            MachoApis.isHelper(import.name, library) -> known(MachoCryptoRole.HELPER)
            MachoApis.looksLikeCrypto(import.name, library) -> known(MachoCryptoRole.NOT_IN_TABLE)
            else -> null
        }
    }

    private class Known(val role: MachoCryptoRole, val match: Match?, val isCryptoKit: Boolean, val isLookup: Boolean) {
        var calls = 0
        var loads = 0
    }

    private class Match(val row: MachoApi, private val confidence: Confidence) {
        private var started = false
        private var function: Long? = null
        private var found = 0L
        private var lookedUp = 0L
        private var firstFound: MachoUse? = null
        private var firstLookup: MachoUse? = null

        /** With nothing but type lookups, the first of them stands for the API. */
        val first: MachoUse? get() = firstFound ?: firstLookup
        val findings: Long get() = if (found == 0L && lookedUp > 0) 1 else found
        val lookups: Long get() = if (found == 0L && lookedUp > 0) lookedUp - 1 else lookedUp

        fun restart() {
            started = false
        }

        /**
         * Calls come by address: with a proven algorithm only the first one in a function is a place of its own; where the
         * algorithm is an argument, or the function is not known, each one is.
         */
        fun isNewPlace(use: MachoUse): Boolean {
            if (started && row.algorithm != null && use.functionStart != null && use.functionStart == function) return false
            started = true
            function = use.functionStart
            return true
        }

        fun add(use: MachoUse, lookup: Boolean) {
            if (lookup) {
                lookedUp++
                if (firstLookup == null) firstLookup = use
            } else {
                found++
                if (firstFound == null) firstFound = use
            }
        }

        fun finding(use: MachoUse, shown: String, owner: OwnerHint?) = AlgorithmUse(
            Location(shown, null, use.address), owner, Usage.CALLED, if (found == 0L) Confidence.LOW else confidence, ID, row.api,
            row.algorithm?.let { ArgValue.Const(it) } ?: ArgValue.Runtime, null, row.params, emptyList(), null,
        )
    }
}
