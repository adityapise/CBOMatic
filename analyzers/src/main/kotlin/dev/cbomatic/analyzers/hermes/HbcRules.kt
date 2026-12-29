package dev.cbomatic.analyzers.hermes

/** What [HbcFlow] does for an instruction. The operands are those of `BytecodeList.def` in facebook/hermes (MIT). */
internal enum class HbcRule(
    /** Whether an exception can come out of it. The rules that say no are those that only copy a value. */
    val throws: Boolean = true,
) {
    /** No rule: every register it names becomes unknown and their objects escape. */
    NONE,

    /** Changes no register and runs no JavaScript. Jumps that only look at values are here. */
    NOTHING,

    /** Puts something unknown into the first register and runs no JavaScript. */
    UNKNOWN,

    /** The same, but it can call `valueOf`, `toString` or a proxy with the other operands. */
    COMPUTE,

    /** A jump that can do so. */
    COMPUTE_JUMP,

    MOV(throws = false),
    PARAM(throws = false),
    INTEGER(throws = false),
    DOUBLE(throws = false),
    ZERO(throws = false),
    TEXT(throws = false),
    UNDEFINED(throws = false),
    NULL(throws = false),
    TRUE(throws = false),
    FALSE(throws = false),
    OTHER_CONSTANT(throws = false),
    JUMP(throws = false),

    THIS,
    COERCE_THIS,
    GLOBAL,
    CHECKED_MOV,
    NEGATE,

    FUNCTION_SCOPE,
    TOP_SCOPE,
    INNER_SCOPE,
    PARENT_SCOPE,
    OUTER_SCOPE,
    CLOSURE_SCOPE,
    STORE_SLOT(throws = false),
    LOAD_SLOT,

    CLOSURE,
    GENERATOR,
    BASE_CLASS,
    DERIVED_CLASS,

    OBJECT,
    OBJECT_WITH_PARENT,
    OBJECT_LITERAL,
    ARRAY,
    ARRAY_LITERAL,

    GET_NAME,
    GET_NAME_RECEIVER,
    GET_VALUE,
    GET_VALUE_RECEIVER,
    GET_INDEX,
    GET_PLACE,
    PUT_NAME,
    PUT_NEW_NAME,
    PUT_INDEX,
    PUT_PLACE,
    DEFINE_VALUE,
    PUT_VALUE,
    PUT_VALUE_RECEIVER,
    ACCESSORS,
    DELETE_NAME,
    DELETE_VALUE,

    CALL_FRAME,
    CONSTRUCT_FRAME,
    CALL_REGISTERS,
    CALL_NEW_TARGET,
    CALL_NEW_TARGET_LONG,
    CALL_REQUIRE,
    CALL_DIRECT,
    CALL_BUILTIN,
    SELECT_OBJECT,
    EVAL,

    RETURN,
    THROW,
    CATCH,
    STOP,
    SWITCH,
    SAVE_GENERATOR,
    RESUME_GENERATOR,
}

internal object HbcRules {
    private val byVersion = java.util.concurrent.ConcurrentHashMap<Int, Array<HbcRule>>()

    /** The rule of each opcode of [version], at the index that is its number. */
    fun of(version: Int): Array<HbcRule> = byVersion.getOrPut(version) {
        val opcodes = HbcOpcodes.of(version)
        Array(opcodes.size) { rule(opcodes[it].name, version == 96) }
    }

    private fun rule(name: String, old: Boolean): HbcRule = when (name) {
        // The names that mean something else in another version.
        "CreateEnvironment" -> if (old) HbcRule.FUNCTION_SCOPE else HbcRule.INNER_SCOPE
        "GetEnvironment" -> if (old) HbcRule.PARENT_SCOPE else HbcRule.OUTER_SCOPE
        else -> NAMES[name] ?: HbcRule.NONE
    }

    private val NAMES: Map<String, HbcRule> = buildMap {
        fun put(rule: HbcRule, names: String) = names.split(' ').forEach { check(put(it, rule) == null) { it } }
        put(
            HbcRule.NOTHING,
            "DeclareGlobalVar ThrowIfHasRestrictedGlobalProperty Debugger AsyncBreakCheck ProfilePoint StartGenerator " +
                "CompleteGenerator CacheNewObject ThrowIfThisInitialized JmpTrue JmpTrueLong JmpFalse JmpFalseLong " +
                "JmpUndefined JmpUndefinedLong JmpTypeOfIs JStrictEqual JStrictEqualLong JStrictNotEqual " +
                "JStrictNotEqualLong JLessN JLessNLong JNotLessN JNotLessNLong JLessEqualN JLessEqualNLong " +
                "JNotLessEqualN JNotLessEqualNLong JGreaterN JGreaterNLong JNotGreaterN JNotGreaterNLong " +
                "JGreaterEqualN JGreaterEqualNLong JNotGreaterEqualN JNotGreaterEqualNLong JmpBuiltinIs " +
                "JmpBuiltinIsLong JmpBuiltinIsNot JmpBuiltinIsNotLong",
        )
        put(
            HbcRule.UNKNOWN,
            "Not TypeOf TypeOfIs StrictEq StrictNeq AddN AddS SubN MulN DivN Inc Dec GetNewTarget GetBuiltinClosure " +
                "CreateRegExp CreatePrivateName GetArgumentsLength ReifyArguments ReifyArgumentsStrict " +
                "ReifyArgumentsLoose",
        )
        put(
            HbcRule.COMPUTE,
            "BitNot Eq Neq Less LessEq Greater GreaterEq Add Sub Mul Div Mod LShift RShift URshift BitAnd BitXor BitOr " +
                "InstanceOf IsIn ToNumber ToNumeric ToInt32 ToUint32 AddEmptyString ToPropertyKey GetArgumentsPropByVal " +
                "GetArgumentsPropByValLoose GetArgumentsPropByValStrict LoadParentNoTraps CreateThis CreateThisForNew " +
                "CreateThisForSuper",
        )
        put(
            HbcRule.COMPUTE_JUMP,
            "JLess JLessLong JNotLess JNotLessLong JLessEqual JLessEqualLong JNotLessEqual JNotLessEqualLong JGreater " +
                "JGreaterLong JNotGreater JNotGreaterLong JGreaterEqual JGreaterEqualLong JNotGreaterEqual " +
                "JNotGreaterEqualLong JEqual JEqualLong JNotEqual JNotEqualLong",
        )
        put(HbcRule.MOV, "Mov MovLong")
        put(HbcRule.PARAM, "LoadParam LoadParamLong")
        put(HbcRule.INTEGER, "LoadConstUInt8 LoadConstInt")
        put(HbcRule.DOUBLE, "LoadConstDouble")
        put(HbcRule.ZERO, "LoadConstZero")
        put(HbcRule.TEXT, "LoadConstString LoadConstStringLongIndex")
        put(HbcRule.UNDEFINED, "LoadConstUndefined")
        put(HbcRule.NULL, "LoadConstNull")
        put(HbcRule.TRUE, "LoadConstTrue")
        put(HbcRule.FALSE, "LoadConstFalse")
        put(HbcRule.OTHER_CONSTANT, "LoadConstEmpty LoadConstBigInt LoadConstBigIntLongIndex")
        put(HbcRule.JUMP, "Jmp JmpLong")
        put(HbcRule.THIS, "LoadThisNS")
        put(HbcRule.COERCE_THIS, "CoerceThisNS")
        put(HbcRule.GLOBAL, "GetGlobalObject")
        put(HbcRule.CHECKED_MOV, "ThrowIfEmpty ThrowIfUndefined")
        put(HbcRule.NEGATE, "Negate")
        put(HbcRule.FUNCTION_SCOPE, "CreateFunctionEnvironment")
        put(HbcRule.TOP_SCOPE, "CreateTopLevelEnvironment")
        put(HbcRule.INNER_SCOPE, "CreateInnerEnvironment")
        put(HbcRule.PARENT_SCOPE, "GetParentEnvironment")
        put(HbcRule.CLOSURE_SCOPE, "GetClosureEnvironment")
        put(HbcRule.STORE_SLOT, "StoreToEnvironment StoreToEnvironmentL StoreNPToEnvironment StoreNPToEnvironmentL")
        put(HbcRule.LOAD_SLOT, "LoadFromEnvironment LoadFromEnvironmentL")
        put(
            HbcRule.CLOSURE,
            "CreateClosure CreateClosureLongIndex CreateGeneratorClosure CreateGeneratorClosureLongIndex " +
                "CreateAsyncClosure CreateAsyncClosureLongIndex",
        )
        put(HbcRule.GENERATOR, "CreateGenerator CreateGeneratorLongIndex")
        put(HbcRule.BASE_CLASS, "CreateBaseClass CreateBaseClassLongIndex")
        put(HbcRule.DERIVED_CLASS, "CreateDerivedClass CreateDerivedClassLongIndex")
        put(HbcRule.OBJECT, "NewObject")
        put(HbcRule.OBJECT_WITH_PARENT, "NewObjectWithParent NewObjectWithBufferAndParent NewTypedObjectWithBuffer")
        put(HbcRule.OBJECT_LITERAL, "NewObjectWithBuffer NewObjectWithBufferLong")
        put(HbcRule.ARRAY, "NewArray")
        put(HbcRule.ARRAY_LITERAL, "NewArrayWithBuffer NewArrayWithBufferLong")
        put(HbcRule.GET_NAME, "GetByIdShort GetById GetByIdLong TryGetById TryGetByIdLong")
        put(HbcRule.GET_NAME_RECEIVER, "GetByIdWithReceiverLong")
        put(HbcRule.GET_VALUE, "GetByVal")
        put(HbcRule.GET_VALUE_RECEIVER, "GetByValWithReceiver")
        put(HbcRule.GET_INDEX, "GetByIndex")
        put(HbcRule.GET_PLACE, "GetOwnBySlotIdx GetOwnBySlotIdxLong")
        put(
            HbcRule.PUT_NAME,
            "PutById PutByIdLong TryPutById TryPutByIdLong PutByIdLoose PutByIdStrict PutByIdLooseLong PutByIdStrictLong " +
                "TryPutByIdLoose TryPutByIdStrict TryPutByIdLooseLong TryPutByIdStrictLong DefineOwnById DefineOwnByIdLong",
        )
        put(HbcRule.PUT_NEW_NAME, "PutNewOwnByIdShort PutNewOwnById PutNewOwnByIdLong PutNewOwnNEById PutNewOwnNEByIdLong")
        put(
            HbcRule.PUT_INDEX,
            "PutOwnByIndex PutOwnByIndexL DefineOwnByIndex DefineOwnByIndexL DefineOwnInDenseArray DefineOwnInDenseArrayL",
        )
        put(HbcRule.PUT_PLACE, "PutOwnBySlotIdx PutOwnBySlotIdxLong")
        put(HbcRule.DEFINE_VALUE, "PutOwnByVal DefineOwnByVal")
        put(HbcRule.PUT_VALUE, "PutByVal PutByValLoose PutByValStrict")
        put(HbcRule.PUT_VALUE_RECEIVER, "PutByValWithReceiver")
        put(HbcRule.ACCESSORS, "PutOwnGetterSetterByVal DefineOwnGetterSetterByVal")
        put(HbcRule.DELETE_NAME, "DelById DelByIdLong")
        put(HbcRule.DELETE_VALUE, "DelByVal")
        put(HbcRule.CALL_FRAME, "Call CallLong")
        put(HbcRule.CONSTRUCT_FRAME, "Construct ConstructLong")
        put(HbcRule.CALL_REGISTERS, "Call1 Call2 Call3 Call4")
        put(HbcRule.CALL_NEW_TARGET, "CallWithNewTarget")
        put(HbcRule.CALL_NEW_TARGET_LONG, "CallWithNewTargetLong")
        put(HbcRule.CALL_REQUIRE, "CallRequire")
        put(HbcRule.CALL_DIRECT, "CallDirect CallDirectLongIndex")
        put(HbcRule.CALL_BUILTIN, "CallBuiltin CallBuiltinLong")
        put(HbcRule.SELECT_OBJECT, "SelectObject")
        put(HbcRule.EVAL, "DirectEval")
        put(HbcRule.RETURN, "Ret")
        put(HbcRule.THROW, "Throw")
        put(HbcRule.CATCH, "Catch")
        put(HbcRule.STOP, "Unreachable")
        put(HbcRule.SWITCH, "SwitchImm UIntSwitchImm StringSwitchImm")
        put(HbcRule.SAVE_GENERATOR, "SaveGenerator SaveGeneratorLong")
        put(HbcRule.RESUME_GENERATOR, "ResumeGenerator")
    }
}
