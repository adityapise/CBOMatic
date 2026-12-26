package dev.cbomatic.analyzers.dex

/**
 * Everything the DEX analyzer needs from one DEX file (§4.2), parsed once. Classes are in descriptor form; the
 * hierarchy covers this file only (types it does not define end the walk).
 */
public class DexIndex(
    /** The entry as shown (`base/dex/classes2.dex`). */
    public val entry: String,
    public val version: Int,
    public val sections: Int,
    public val strings: List<String>,
    /** Every type the file references (type section), sorted. */
    public val referencedTypes: List<String>,
    public val classes: Map<String, ClassInfo>,
    public val callSites: List<CallSite>,
    public val arrays: List<ArrayData>,
    public val staticConstants: List<StaticConstant>,
    public val methodCount: Int,
    public val codeBytes: Long,
    public val instructionCount: Long,
    /** Every `new-instance`, in file order. */
    public val instantiations: List<Instantiation> = emptyList(),
    /** Class → method symbol from its `dalvik.annotation.EnclosingMethod` annotation (anonymous and local classes). */
    public val enclosingMethods: Map<String, String> = emptyMap(),
    /** `const-string` values that contain a knowledge marker, per class; sorted and distinct (P08). */
    public val markerStrings: List<MarkerString> = emptyList(),
    /** Every `native` method, sorted. */
    public val nativeMethods: List<NativeMethod> = emptyList(),
    /** Bodies of `checkServerTrusted`- and `verify`-shaped methods, by method symbol (P12, [MethodBody]). */
    public val methodBodies: Map<String, MethodBody> = emptyMap(),
    /** Static reads of the fields in [TlsCodeDetector.WATCHED_FIELDS], in file order. */
    public val fieldReads: List<FieldRead> = emptyList(),
    /** `LambdaMetafactory` `invoke-custom` sites, in file order. */
    public val lambdaSites: List<LambdaSite> = emptyList(),
    /** `const-string` uses of strings of at least [DexIndexer.LONG_STRING] characters, in file order (P14b material scan). */
    public val longStrings: List<StringUse> = emptyList(),
    /** Method and `const-string` counts per defined class (P15 obfuscation indicators). */
    public val classStats: Map<String, ClassCodeStats> = emptyMap(),
    /** Every `const-string` use, in file order, of the methods that hold a `sha256/` or `sha1/` string (P11b pin scan). */
    public val pinMethodStrings: List<StringUse> = emptyList(),
    /** R8-merged lambda classes (an int field `$r8$classId`), by class (TRI01-1). */
    public val mergedLambdas: Map<String, MergedLambda> = emptyMap(),
) {
    /** Direct supertypes of [type] (superclass, then interfaces); empty for types not defined here. */
    public fun directSupertypes(type: String): List<String> = classes[type]?.let { c -> listOfNotNull(c.superType) + c.interfaces }.orEmpty()

    /** Every supertype reachable from [type] through classes defined in this file, sorted. */
    public fun allSupertypes(type: String): List<String> {
        val seen = sortedSetOf<String>()
        val stack = ArrayDeque(directSupertypes(type))
        while (stack.isNotEmpty()) {
            val t = stack.removeLast()
            if (seen.add(t)) stack.addAll(directSupertypes(t))
        }
        return seen.toList()
    }

    /** True if [type] extends or implements [target], directly or through intermediate classes or interfaces. */
    public fun isSubtypeOf(type: String, target: String): Boolean = target in allSupertypes(type)

    /** Classes defined here that extend or implement [target], sorted. */
    public fun subtypesOf(target: String): List<String> = classes.keys.filter { isSubtypeOf(it, target) }.sorted()

    /** The superclass chain of [type] (excluding itself), as far as this file defines it. */
    public fun superclassChain(type: String): List<String> = buildList {
        var t = classes[type]?.superType
        val seen = mutableSetOf(type)
        while (t != null && seen.add(t)) {
            add(t)
            t = classes[t]?.superType
        }
    }
}
