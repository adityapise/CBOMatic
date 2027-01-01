package dev.cbomatic.analyzers.dex.sinks

import dev.cbomatic.analyzers.dex.CallSite
import dev.cbomatic.analyzers.dex.DexIndex
import dev.cbomatic.analyzers.dex.Instantiation
import dev.cbomatic.analyzers.dex.MergedLambda
import dev.cbomatic.api.Location
import dev.cbomatic.api.OwnerHint

/**
 * Follows synthetic code to the method that owns it (§5.1.2, P06b owner decision 2):
 * - lambda classes (`$$ExternalSyntheticLambda*`, `-$$Lambda$`): the method that does `new-instance` of the class;
 * - anonymous and local classes (`$1`): the `EnclosingMethod` annotation, else the creating method;
 * - outline helpers (`$$ExternalSyntheticOutline*`, `$$ExternalSyntheticApiModelOutline*`) and javac/D8 lambda
 *   bodies (`lambda$name$N`): every caller gets its own location;
 * - `$-CC`, `$WhenMappings`, `$Companion`: the location stays; the component hint is the outer class.
 * The new location is the creating or calling instruction in the enclosing method.
 */
public class Attribution(
    private val instantiations: List<Instantiation>,
    private val enclosingMethods: Map<String, String>,
    private val callSites: List<CallSite>,
    /** R8-merged lambda classes: a finding in one `$r8$classId` branch goes only to the creators with that id (TRI01-1). */
    private val merged: Map<String, MergedLambda> = emptyMap(),
) {
    private val creators: Map<String, List<Instantiation>> = instantiations.groupBy { it.type }
    private val callers: Map<Pair<String, String>, List<Location>> = callSites.groupBy({ it.ownerType to it.methodName }, { it.location })

    /** The locations a finding at [loc] is reported at (one per caller for outlines). */
    public fun locate(loc: Location): List<Location> = locate(loc, MAX_DEPTH).distinct()

    private fun locate(loc: Location, depth: Int): List<Location> {
        val symbol = loc.symbol ?: return listOf(loc)
        if (depth == 0) return listOf(loc)
        val cls = symbol.substringBefore("->")
        val method = symbol.substringAfter("->").substringBefore("(")
        val next: List<Location> = when {
            isOutline(cls) || method.startsWith(LAMBDA_METHOD) -> callers[cls to method].orEmpty()
            LAMBDA.any { it in cls } -> creatorsOf(cls, loc).ifEmpty { enclosed(cls, loc) }
            // R8 drops EnclosingMethod when it merges `$1`-style classes; the class id picks the creator instead.
            ANONYMOUS.containsMatchIn(cls) && cls in merged -> creatorsOf(cls, loc).ifEmpty { enclosed(cls, loc) }
            ANONYMOUS.containsMatchIn(cls) -> enclosed(cls, loc).ifEmpty { creatorsOf(cls, loc) }
            else -> return listOf(loc)
        }
        return if (next.isEmpty()) listOf(loc) else next.flatMap { locate(it, depth - 1) }
    }

    /**
     * The `new-instance` sites of [cls]. For a merged class (`$r8$classId`), when [loc] lies in a `$r8$classId` branch,
     * only the sites whose constructor gets an id of that branch; a site whose id is not a known constant stays. A
     * method of a merged class without such a switch (R8 horizontal class merging) belongs to one of the merged
     * classes, but nothing tells which: no creator, so the finding stays where the code is (TRI01-1, Aegis).
     */
    private fun creatorsOf(cls: String, loc: Location): List<Location> {
        val all = creators[cls].orEmpty()
        val m = merged[cls]
        if (m != null && loc.symbol !in m.switches) return emptyList()
        val ids = m?.idsAt(loc.symbol, loc.offset)
        val p = m?.idParam
        if (ids == null || p == null) return all.map { it.location }
        return all.filter { c -> c.ctorInts.getOrNull(p)?.let { ids.matches(it.toInt()) } ?: true }.map { it.location }
    }

    private fun enclosed(cls: String, loc: Location): List<Location> {
        val m = enclosingMethods[cls] ?: return emptyList()
        val at = creators[cls].orEmpty().firstOrNull { it.location.symbol == m }?.location
        return listOf(at ?: Location(loc.file, m, null))
    }

    public companion object {
        private const val MAX_DEPTH = 6
        private const val LAMBDA_METHOD = "lambda$"
        private val OUTLINE = listOf("\$\$ExternalSyntheticOutline", "\$\$ExternalSyntheticApiModelOutline")
        private val LAMBDA = listOf("\$\$ExternalSyntheticLambda", "-\$\$Lambda\$")
        private val ANONYMOUS = Regex("\\$[0-9]+;$")
        private val SUFFIXES = listOf("\$\$External", "\$-CC", "\$WhenMappings", "\$Companion")

        public val NONE: Attribution = Attribution(emptyList(), emptyMap(), emptyList())

        public fun of(index: DexIndex): Attribution = Attribution(index.instantiations, index.enclosingMethods, index.callSites, index.mergedLambdas)

        /** An R8 or D8 outline helper: its callers can be in another DEX file, where they are not seen. */
        public fun isOutline(cls: String): Boolean = OUTLINE.any { it in cls }

        /** [hint] as the typed owner hint of a finding in compiled code. */
        public fun codeHint(symbol: String?): OwnerHint.CodePackage? = hint(symbol)?.let(OwnerHint::CodePackage)

        /** The component hint: the dotted outer class of [symbol] (`Lcom/x/Foo$1;->m()V` → `com.x.Foo`). */
        public fun hint(symbol: String?): String? {
            var cls = symbol?.substringBefore("->")?.removePrefix("L")?.removeSuffix(";") ?: return null
            val lambdaAt = cls.indexOf("-\$\$Lambda\$")
            if (lambdaAt >= 0) cls = cls.substring(0, lambdaAt) + cls.substring(lambdaAt + "-\$\$Lambda\$".length).substringBefore('$')
            SUFFIXES.forEach { s -> cls = cls.substringBefore(s) }
            cls = cls.substringBefore('$')
            return cls.replace('/', '.')
        }
    }
}
