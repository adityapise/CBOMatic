package dev.cbomatic.analyzers.hermes

/** Where a value comes from. */
public sealed interface HbcOrigin {
    /** One of 1 to 16 values of modules. */
    public data class Known(val values: Set<HbcModuleValue>) : HbcOrigin

    public data class Unknown(val reason: HbcOriginReason) : HbcOrigin
}

/**
 * What reading [names], one after the other, from the exports of module number [module] gives. Like [HbcValue.Path] it
 * is a name for that value.
 */
public data class HbcModuleValue(val module: Int, val names: List<HbcKey>)

/** Why [HbcModules] does not say where a value comes from. */
public enum class HbcOriginReason {
    /** The dataflow of the function does not know the value. */
    UNKNOWN_VALUE,

    /** A parameter of a function that is no module, or that something else than `__d` may call. */
    PARAMETER,

    /** What a call gave that neither loads a module nor is one of the known helpers. */
    CALL_RESULT,

    /** A text, an object made here, a function, `require` itself and the like. */
    NOT_A_MODULE,

    /** A captured variable that is written more than once, or a global that is. */
    SEVERAL_WRITES,

    /** No write to the captured variable or global was found. */
    NO_WRITE,

    /**
     * It is not clear which variable is meant, or a write to an unknown variable, or a function that could not be read,
     * may have changed it.
     */
    UNKNOWN_SCOPE,

    /** `require` gets no number, or one from a dependency array that is not known or may have been changed. */
    UNKNOWN_INDEX,

    /** The number of a module that no `__d` defines, or more than one, or in a way that is not known. */
    UNKNOWN_MODULE,

    /** The result of an import helper, where it depends on `__esModule` whether that is the module or an object with it. */
    INTEROP,

    /** Variables or exports that lead back to themselves. */
    CIRCLE,

    /** More steps, values or names than allowed. */
    LIMIT,
}

/** How far the calls in the functions of modules are understood. */
public data class HbcModuleCounts(
    /** Calls of `__d` with a number of their own. */
    val modules: Int,
    /** Numbers that were defined more than once or with an unknown function. */
    val unknownModules: Int,
    /** Calls of `require`, `importDefault` and `importAll` in the function of the module itself. */
    val directCalls: Int,
    val directResolved: Int,
    /** The same in the functions inside it. */
    val nestedCalls: Int,
    val nestedResolved: Int,
    /** Calls of an import helper. */
    val helperCalls: Int,
    val otherCalls: Int,
    /** Of these, those whose callee comes from a module. */
    val otherResolved: Int,
    /** Why the module that `require` gives is not known. */
    val requireReasons: Map<HbcOriginReason, Int>,
    /** Why the callee of another call is not known. */
    val calleeReasons: Map<HbcOriginReason, Int>,
    /**
     * Values that were too many steps away and were found on a second way. One that is not found at all could be the
     * exports of any module: then [HbcModules.error] is [HbcOriginReason.LIMIT].
     */
    val retried: Int,
)
