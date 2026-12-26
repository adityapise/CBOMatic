package dev.cbomatic.api

/**
 * Sort orders of every list that reaches output (DESIGN §8.10, Appendix C). Constructors reject lists that are not
 * sorted and distinct in these orders; producers call [sortedDistinct] first.
 */
public object ModelOrder {
    private val nullsFirstString: Comparator<String?> = nullsFirst(naturalOrder())
    private val nullsFirstLong: Comparator<Long?> = nullsFirst(naturalOrder())

    /** Occurrences sort by file, symbol and offset, then by the remaining fields so that the order is total. */
    public val occurrence: Comparator<Occurrence> =
        compareBy<Occurrence, String>(nullsFirstString) { it.loc.file }
            .thenBy(nullsFirstString) { it.loc.symbol }
            .thenBy(nullsFirstLong) { it.loc.offset }
            .thenBy { it.componentRef }
            .thenBy(nullsFirstString) { it.sinkApi }
            .thenBy { it.analyzer }
            .thenBy { it.usage }
            .thenBy { it.confidence }
            .thenBy { it.resolvedArgs.toString() }

    public val component: Comparator<Component> = compareBy { it.ref }
    public val asset: Comparator<Asset> = compareBy { it.bomRef }
    /** Hits sort by severity (most severe first), then rule ID (A.4). */
    public val ruleHit: Comparator<RuleHit> = compareBy<RuleHit> { it.severity }.thenBy { it.ruleId }
    public val componentNote: Comparator<ComponentNote> = compareBy<ComponentNote> { it.componentRef }.thenBy { it.hit.ruleId }
    public val signal: Comparator<CoverageSignal> = compareBy<CoverageSignal> { it.code }.thenBy { it.detail }
    public val diagnostic: Comparator<AnalyzerDiagnostic> =
        compareBy<AnalyzerDiagnostic> { it.analyzer }.thenBy { it.code }.thenBy { it.status }.thenBy { it.affectedFiles.joinToString("\n") }
    public val signerCert: Comparator<SignerCertRef> = compareBy<SignerCertRef> { it.sha256 }.thenBy { it.role }
    public val const: Comparator<ArgValue.Const> = compareBy { it.v }

    /** Returns the list sorted by [comparator] with equal elements removed. */
    public fun <T> List<T>.sortedDistinct(comparator: Comparator<in T>): List<T> {
        val sorted = sortedWith(comparator)
        return sorted.filterIndexed { i, e -> i == 0 || comparator.compare(sorted[i - 1], e) != 0 }
    }

    /** Returns the list in natural order with duplicates removed. */
    public fun <T : Comparable<T>> List<T>.sortedDistinct(): List<T> = sortedDistinct(naturalOrder())

    internal fun <T> requireSortedDistinct(list: List<T>, comparator: Comparator<in T>, what: String) {
        for (i in 1 until list.size) {
            require(comparator.compare(list[i - 1], list[i]) < 0) { "$what must be sorted and distinct (index $i)" }
        }
    }

    internal fun <T : Comparable<T>> requireSortedDistinct(list: List<T>, what: String): Unit =
        requireSortedDistinct(list, naturalOrder(), what)
}
