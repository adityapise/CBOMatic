package dev.cbomatic.analyzers.hermes

/** The name of a property. */
public sealed interface HbcKey {
    /** [text] decides what is equal; [string], an index into [HbcFile.strings] that has this text, is what is printed. */
    public class Name internal constructor(public val text: String, public val string: Int) :
        HbcKey,
        Comparable<Name> {
        override fun equals(other: Any?): Boolean = other is Name && other.text == text

        override fun hashCode(): Int = text.hashCode()

        /** Lets a hash map find a name among many that a file chose to have the same hash code. */
        override fun compareTo(other: Name): Int = text.compareTo(other.text)

        override fun toString(): String = "Name(string=$string)"
    }

    /** An array index, also when the file gives it as a string of digits. */
    public data class Index(val value: Long) : HbcKey
}

/** An environment: where the captured variables of a function live. */
public sealed interface HbcScope {
    /** The one that the instruction at byte [offset] of this body creates. */
    public data class Own(val offset: Int) : HbcScope

    /** The one the closure of this function was made in (0), or [levels] above it. */
    public data class Up(val levels: Int) : HbcScope

    /**
     * The one that variable [slot] of [Up] ([levels]) held when it was read, or [above] levels above that. The compiler of 98 and 99 keeps the
     * environments of a generator or async function that way from one `yield` to the next.
     */
    public data class Held(val levels: Int, val slot: Int, val above: Int = 0) : HbcScope

    /** There is none: the compiler gives `undefined` to a function that captures nothing. */
    public data object None : HbcScope
}

/** What a register may hold. Offsets are those of instructions, in bytes from the start of the body. */
public sealed interface HbcValue {
    public data object Unknown : HbcValue

    /** [string] indexes [HbcFile.strings]. */
    public data class Text(val string: Int) : HbcValue

    public data class Number(val value: Double) : HbcValue

    public data class Bool(val value: Boolean) : HbcValue

    public data object Null : HbcValue

    public data object Undefined : HbcValue

    /** [scope] is null if it is not known. */
    public data class Closure(val function: Int, val scope: HbcScope?) : HbcValue

    /** The object or array that the instruction at [offset] created last. */
    public data class Made(val offset: Int) : HbcValue

    /** Parameter [number]; 0 is `this`. */
    public data class Param(val number: Long) : HbcValue

    public data object Global : HbcValue

    /** What the call or `new` at [offset] gave, the last time it ran. */
    public data class Result(val offset: Int) : HbcValue

    /** What variable [slot] of [scope] held when it was read. */
    public data class Slot(val scope: HbcScope, val slot: Int) : HbcValue

    public data class Environment(val scope: HbcScope) : HbcValue

    /**
     * What reading [keys], one after the other, from [base] gave. It is a name for that value and no proof that nobody
     * replaced it: with a [base] of [Made] the object had no such property of its own when it was read.
     */
    public data class Path(val base: HbcValue, val keys: List<HbcKey>) : HbcValue

    /** One of 2 to 16 values, none of them [Unknown] or [OneOf]. */
    public data class OneOf(val values: Set<HbcValue>) : HbcValue
}

/** The contents of an object or array at one moment. */
public class HbcObject internal constructor(
    /** The properties that were set one by one, or come from an object literal. */
    public val fields: Map<HbcKey, HbcValue>,
    /** False: it may have more properties than those given here. */
    public val complete: Boolean,
    /** The constant elements of an array literal, from index 0. [fields] wins over them. */
    public val elements: List<HbcLiteral>,
) {
    /** The value of [key]; null if the object has no such property of its own. */
    public operator fun get(key: HbcKey): HbcValue? =
        fields[key] ?: element(elements, key) ?: if (complete) null else HbcValue.Unknown

    override fun equals(other: Any?): Boolean =
        other is HbcObject && other.complete == complete && other.fields == fields && other.elements == elements

    override fun hashCode(): Int = 31 * fields.hashCode() + elements.hashCode()

    override fun toString(): String = "HbcObject(fields=$fields, complete=$complete, elements=${elements.size})"

    internal companion object {
        fun element(elements: List<HbcLiteral>?, key: HbcKey): HbcValue? {
            if (elements == null || key !is HbcKey.Index || key.value >= elements.size) return null
            return value(elements[key.value.toInt()])
        }

        fun value(literal: HbcLiteral): HbcValue = when (literal) {
            HbcLiteral.Null -> HbcValue.Null
            HbcLiteral.Undefined -> HbcValue.Undefined
            HbcLiteral.PrivateName -> HbcValue.Unknown
            is HbcLiteral.Bool -> HbcValue.Bool(literal.value)
            is HbcLiteral.Integer -> HbcValue.Number(literal.value.toDouble())
            is HbcLiteral.Real -> HbcValue.Number(literal.value)
            is HbcLiteral.Text -> HbcValue.Text(literal.string)
        }
    }
}

public enum class HbcCallKind {
    CALL,

    /** `new`, and `super(...)`. */
    CONSTRUCT,

    /** A builtin of Hermes, given by its number. */
    BUILTIN,
}

/**
 * What one instruction does, at byte [offset] of the body. `objects` holds the contents, just before the instruction, of
 * the objects its values name, by the offset in [HbcValue.Made], three levels deep. An object that is missing there lies
 * deeper: nothing is said about it.
 */
public sealed interface HbcFact {
    public val offset: Int

    public data class Call(
        override val offset: Int,
        val kind: HbcCallKind,
        /** [HbcValue.Unknown] for a builtin. */
        val callee: HbcValue,
        /** The number of the builtin in `Builtins.def`, or -1. */
        val builtin: Int,
        /** Number 0 is `this`. Null: not known, not even how many. */
        val arguments: List<HbcValue>?,
        val objects: Map<Int, HbcObject>,
    ) : HbcFact

    public data class Return(override val offset: Int, val value: HbcValue, val objects: Map<Int, HbcObject>) : HbcFact

    /** Null as [scope]: it can be any environment. */
    public data class SlotWrite(
        override val offset: Int,
        val scope: HbcScope?,
        val slot: Int,
        val value: HbcValue,
        val objects: Map<Int, HbcObject>,
    ) : HbcFact

    /**
     * A property is set, defined or deleted; deleted and accessor properties have the value [HbcValue.Unknown]. Writes
     * to an object that only this function can reach so far are not given: they are in the contents of the object.
     * Null as [key]: it can be any property.
     */
    public data class PropertyWrite(
        override val offset: Int,
        val target: HbcValue,
        val key: HbcKey?,
        val value: HbcValue,
        val objects: Map<Int, HbcObject>,
    ) : HbcFact

    /**
     * From here on nothing is known about what [value] names, or about the fields of an object in it that only this function
     * can reach so far: a property of it is read whose name is known only at run time, or the object gets such a property, an
     * accessor or a new prototype, or loses a property.
     */
    public data class Lost(override val offset: Int, val value: HbcValue, val objects: Map<Int, HbcObject>) : HbcFact

    /** [function] is created here, as a closure, a class or the body of a generator, in [scope], which is null if it is not known. */
    public data class Child(override val offset: Int, val function: Int, val scope: HbcScope?) : HbcFact

    /** An environment is created here. [parent] is null if it is not known. */
    public data class Scope(override val offset: Int, val parent: HbcScope?) : HbcFact
}

/** Why there are no facts for a function. */
public enum class HbcFlowError {
    /** It needs more steps, or has more instructions, than one function may. */
    FUNCTION_LIMIT,

    /** The functions before it used up the steps for the file. */
    FILE_LIMIT,
}

/** The facts of one body, in the order of its instructions. Instructions that cannot be reached have none. */
public class HbcFunctionFacts internal constructor(
    /** The functions that have this body, frame size and exception table; or all functions of size 0, given last. */
    public val functions: List<Int>,
    public val error: HbcFlowError?,
    /** Empty if there is an [error]. */
    public val facts: List<HbcFact>,
    /** The work it took. */
    public val steps: Long,
)
