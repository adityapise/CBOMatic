package dev.cbomatic.analyzers.jvm

/** A class file as read from a library: entry [name] of the jar [container] ("" = the input itself). */
public class ClassFile(public val container: String, public val name: String, public val bytes: ByteArray)

/** Where a class came from. */
public data class ClassRef(val container: String, val name: String)

/** Why a class is not in any DEX file. */
public enum class ClassFailure {
    /** No class name: not a class file, or damaged (a length runs past the end). */
    NOT_A_CLASS,

    /** The class inside differs from the entry name. */
    NAME_MISMATCH,

    /** A class of this name was already taken from an earlier entry. */
    DUPLICATE,

    /** Written for a Java version newer than D8 knows, see [JvmToDex.MAX_MAJOR]. */
    TOO_NEW,

    /** D8 refused this class. */
    REJECTED,

    /** The conversion of its jar stopped before this class, see [ConvertedJar.problem]. */
    JAR_NOT_ANALYSED,
}

public data class FailedClass(val ref: ClassRef, val reason: ClassFailure)

/** One DEX file D8 made, `classes.dex`, `classes2.dex`, … per jar. Only in memory. */
public class DexFile(public val name: String, public val bytes: ByteArray)

/** The result for one jar. [bytes] and [analysedBytes] are class-file bytes, never DEX sizes; [analysedBytes] counts converted classes only. */
public class ConvertedJar(
    public val container: String,
    public val dex: List<DexFile>,
    public val bytes: Long,
    public val analysedBytes: Long,
    /** Null, or one of the `D8-` codes of [JvmToDex]: then [dex] holds only what was converted before it stopped. */
    public val problem: String?,
)

/** A D8 warning. [message] quotes untrusted input: it is capped, and must be sanitised like any input text. */
public data class D8Warning(val container: String, val name: String?, val message: String)

/**
 * Every class given to [JvmToDex.convert] is either a value of [classes] or in [failed].
 */
public class JvmDex(
    /** By container. */
    public val jars: List<ConvertedJar>,
    /** DEX type (`Lcom/bank/Login;`) to the entry it came from, sorted. */
    public val classes: Map<String, ClassRef>,
    /** By container, then name. */
    public val failed: List<FailedClass>,
    /** Sorted, distinct, at most [JvmToDex.MAX_WARNINGS]. */
    public val warnings: List<D8Warning>,
)
