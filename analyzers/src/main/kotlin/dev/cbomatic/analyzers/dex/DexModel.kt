package dev.cbomatic.analyzers.dex

import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.Location

/** How a method is invoked. */
public enum class InvokeKind { VIRTUAL, SUPER, DIRECT, STATIC, INTERFACE, POLYMORPHIC, CUSTOM }

/**
 * One invoke instruction (§4.2 CallSite IR). [resolvedArgs] is positional (the receiver first for non-static
 * calls); in P06a every argument is [ArgValue.Runtime] and P07 resolves constants from [argRegisters].
 */
public data class CallSite(
    val ownerType: String,
    val methodName: String,
    val descriptor: String,
    val resolvedArgs: List<ArgValue>,
    val location: Location,
    val kind: InvokeKind,
    val argRegisters: List<Int>,
    /** Index of the instruction in its method (P07 walks back from here). */
    val instructionIndex: Int,
    /**
     * Per argument (same positions as [resolvedArgs]): the [instructionIndex] of the call in the same method that made
     * the object now in that register, or null. "Made" = the `<init>` call after `new-instance`, or the call whose
     * result `move-result-object` stored. A straight-line pass per method: `move-object` copies the link, any other
     * write clears it, branches are ignored (P06b owner decision 1).
     */
    val argOrigins: List<Int?> = emptyList(),
    /** Per argument: a value-source marker such as `device-id` (Appendix C step 5), or null. */
    val argSources: List<String?> = emptyList(),
    /**
     * A key size in bits proven by [KeySizePass]: on a `Cipher.getInstance` call, what every `Cipher.init` on that
     * cipher in this method gets; on a `SecretKeySpec.<init>` call, the length of its key. Null when it is not proven
     * or paths differ. A size only, never key bytes (§5.5).
     */
    val keyBits: Int? = null,
    /**
     * Only on the calls [KeySpecPass] reads (key size calls, F02g; calls that make or use a key, F02c): every value the
     * followed parameter may hold on any path (the first one, for `Cipher.init` the key).
     * Null on other calls, and when the method was not tracked.
     */
    val firstParam: ArgSet? = null,
)

/**
 * The possible values of one argument: the [calls] (instruction indexes of the `<init>`, `build()`, factory or decoder call)
 * that made the object,
 * the [ints], and [open] = also something not known.
 */
public data class ArgSet(val calls: List<Int>, val ints: List<Long>, val open: Boolean) {
    public companion object {
        public val UNKNOWN: ArgSet = ArgSet(emptyList(), emptyList(), true)
    }
}

/** A string constant (`const-string`) in a method of [classType] that contains one of the knowledge marker strings. */
public data class MarkerString(val classType: String, val value: String)

/** A `const-string` of [value] at [location] (method symbol and code-unit offset). */
public data class StringUse(val value: String, val location: Location)

/**
 * Per defined class, for the A.15 obfuscation indicators (P15): [methods] defined, [constStringMethods] of them with a
 * `const-string`, and the distinct `const-string` values that contain no space, sorted.
 */
public data class ClassCodeStats(val methods: Int, val constStringMethods: Int, val noSpaceStrings: List<String>)

/** A `native` method; JNI registration keeps its name under R8 (§5.1.7 Conscrypt). */
public data class NativeMethod(val classType: String, val name: String)

/**
 * An `invoke-custom` call site bootstrapped by `LambdaMetafactory` (a lambda D8 did not desugar): it makes an
 * [interfaceType] (the call site's return type) whose [samName] method runs [implMethod] (`Lx;->m(..)R`).
 */
public data class LambdaSite(val interfaceType: String, val samName: String, val implMethod: String?, val location: Location)

/** A static field read (`sget*`) of [field] (`Lx;->NAME:Ltype;`) at [location]. */
public data class FieldRead(val field: String, val location: Location)

/**
 * A `new-instance` of [type] at [location] (used to find the method that creates a lambda or anonymous class).
 * [ctorInts]: per declared parameter of the `<init>` call on the new object, the int constant passed when it is known
 * in the same basic block (an R8 merged-lambda class id, TRI01-1), else null; empty when the constructor takes no int.
 */
public data class Instantiation(val type: String, val location: Location, val ctorInts: List<Long?> = emptyList())

/** A class defined in the DEX file: descriptor form (`Lcom/x/Foo;`). */
public data class ClassInfo(val type: String, val superType: String?, val interfaces: List<String>, val accessFlags: Int)

/** A `fill-array-data` payload, keyed by its method and code-unit offset. */
public data class ArrayData(val methodSymbol: String, val payloadOffset: Int, val elementWidth: Int, val values: List<Long>)

/** A static field with a constant initial value (`static_values`). */
public data class StaticConstant(val classType: String, val name: String, val type: String, val value: String)
