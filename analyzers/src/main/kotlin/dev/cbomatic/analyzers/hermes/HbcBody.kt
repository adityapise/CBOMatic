package dev.cbomatic.analyzers.hermes

/**
 * What [HbcModules] keeps of the facts of one body, which several functions may share. Offsets mean what they mean in
 * [HbcValue]; the lists are in the order of the instructions.
 */
internal class HbcBody(
    /** False: the function could not be read or is over a limit, and may do anything. */
    val readable: Boolean,
    val calls: List<Call> = emptyList(),
    val children: List<Child> = emptyList(),
    val scopes: List<Scope> = emptyList(),
    val slotWrites: List<SlotWrite> = emptyList(),
    val writes: List<Write> = emptyList(),
    /** Values that other code gets, where they can be the parameters of a module, by themselves or in an object. */
    val given: List<HbcValue> = emptyList(),
    val defines: List<Define> = emptyList(),
    /** What the function returns, if it is one thing. */
    val returned: HbcValue? = null,
    /** It returns its parameter or a new `{default: parameter}`, does nothing else, and names `__esModule`. */
    val isInterop: Boolean = false,
) {
    /**
     * [argument] is the first one after `this`, or null if there is none or it is not known. [others]: those after it that
     * can be of a module.
     */
    class Call(
        val offset: Int,
        val kind: HbcCallKind,
        val callee: HbcValue,
        val argument: HbcValue?,
        val others: List<HbcValue> = emptyList(),
        /** It has a second argument, or that is not known. */
        val hasMore: Boolean = true,
    )

    class Child(val function: Int, val scope: HbcScope?)

    class Scope(val offset: Int, val parent: HbcScope?)

    class SlotWrite(val scope: HbcScope?, val slot: Int, val value: HbcValue)

    /**
     * A property gets [value], or what the function [getter] returns if that is not -1. [content] is what [value] holds,
     * if it is an object that nothing else in the function names.
     */
    class Write(
        val target: HbcValue,
        val key: HbcKey?,
        val value: HbcValue,
        val getter: Int = -1,
        val content: HbcObject? = null,
    )

    enum class HeldBy { CALL, WRITE, VARIABLE, RETURN, RETURNED_OBJECT, LOST }

    /**
     * [value], which can be of a module, goes where [HbcModules] does not follow it by itself: it is a member of an object or
     * array that a call gets, that is written or returned, or it is what is returned, or of [HbcFact.Lost]. [index]: the offset of the call,
     * return or loss, or the number in [writes] or [slotWrites]. [field]: its name in the object; null if it lies deeper.
     */
    class Held(val by: HeldBy, val index: Int, val value: HbcValue, val field: HbcKey?)

    /** A call of `__d`, here called [name]. [dependencies] is null if there are none, or they are not known. */
    class Define(val name: String, val factory: HbcValue, val id: HbcValue, val dependencies: HbcObject?)

    fun call(offset: Int): Call? = calls.getOrNull(calls.binarySearch { it.offset.compareTo(offset) })

    companion object {
        val UNREADABLE = HbcBody(readable = false)
    }
}

/** Makes an [HbcBody] of the facts of one body. */
internal class HbcBodyReader(private val file: HbcFile, private val facts: List<HbcFact>, private val namesEsModule: Boolean) {
    private val given = ArrayList<HbcValue>()
    private val defines = ArrayList<HbcBody.Define>()
    private val writes = ArrayList<HbcBody.Write>()

    /** Kept apart from the [HbcBody], with a limit of its own. */
    val held = ArrayList<HbcBody.Held>()

    private var variables = 0

    /** What a property with a name that is not known was read from. */
    private val read = HashSet<HbcValue>()

    /** Of each object made here: in how many facts it is named, itself or in another object. Only of those wanted. */
    private val named = HashMap<Int, Int>()

    /** How often a function is a value in the facts, without its creation. */
    private val closures = HashMap<Int, Int>()

    fun read(): HbcBody {
        for (fact in facts) {
            when (fact) {
                is HbcFact.Call -> if (defineOf(fact) != null) fact.arguments?.getOrNull(3)?.let { want(it) }
                is HbcFact.PropertyWrite -> want(fact.value)
                else -> Unit
            }
        }
        if (named.isNotEmpty() || facts.any { it is HbcFact.Call && defineOf(it) != null }) facts.forEach { count(it) }
        for (fact in facts) if (fact is HbcFact.Lost) read += members(fact.value)
        val calls = ArrayList<HbcBody.Call>()
        val returned = LinkedHashSet<HbcValue>()
        for (fact in facts) {
            when (fact) {
                is HbcFact.Call -> {
                    val others = fact.arguments.orEmpty().drop(2).flatMap(::members).filter(::canBeOfModule)
                    calls += HbcBody.Call(fact.offset, fact.kind, fact.callee, fact.arguments?.getOrNull(1), others, fact.arguments == null || fact.arguments.size > 2)
                    call(fact)
                    hold(fact)
                }
                is HbcFact.PropertyWrite -> {
                    val content = (fact.value as? HbcValue.Made)?.takeIf { named[it.offset] == 1 }?.let { fact.objects[it.offset] }
                    hold(HbcBody.HeldBy.WRITE, writes.size, fact.value, fact.objects)
                    writes += HbcBody.Write(fact.target, fact.key, fact.value, content = content)
                    contents(fact.objects)
                }
                is HbcFact.Return -> {
                    // More than two are never needed.
                    if (returned.size <= 2) returned += members(fact.value)
                    give(fact.value)
                    contents(fact.objects)
                    members(fact.value).filter(::canBeOfModule).mapTo(held) { HbcBody.Held(HbcBody.HeldBy.RETURN, fact.offset, it, null) }
                    hold(HbcBody.HeldBy.RETURNED_OBJECT, fact.offset, fact.value, fact.objects)
                }
                is HbcFact.SlotWrite -> {
                    contents(fact.objects)
                    hold(HbcBody.HeldBy.VARIABLE, variables++, fact.value, fact.objects)
                }
                is HbcFact.Lost -> {
                    members(fact.value).filter(::canBeOfModule).mapTo(held) { HbcBody.Held(HbcBody.HeldBy.LOST, fact.offset, it, null) }
                    hold(HbcBody.HeldBy.LOST, fact.offset, fact.value, fact.objects)
                }
                is HbcFact.Child, is HbcFact.Scope -> Unit
            }
        }
        return HbcBody(
            readable = true,
            calls = calls,
            children = facts.filterIsInstance<HbcFact.Child>().map { HbcBody.Child(it.function, it.scope) },
            scopes = facts.filterIsInstance<HbcFact.Scope>().map { HbcBody.Scope(it.offset, it.parent) },
            slotWrites = facts.filterIsInstance<HbcFact.SlotWrite>().map { HbcBody.SlotWrite(it.scope, it.slot, it.value) },
            writes = writes,
            given = given,
            defines = defines,
            returned = returned.singleOrNull(),
            isInterop = namesEsModule && isInterop(returned),
        )
    }

    private fun members(value: HbcValue): Collection<HbcValue> = if (value is HbcValue.OneOf) value.values else listOf(value)

    private fun hold(call: HbcFact.Call) {
        val arguments = call.arguments ?: return
        // `C.AES[name](...)`: only `this` is known, and the read before it gave that already.
        if (call.callee == HbcValue.Unknown && call.kind != HbcCallKind.BUILTIN) {
            arguments.firstOrNull()?.let(::members).orEmpty().filter { canBeOfModule(it) && it !in read }
                .mapTo(held) { HbcBody.Held(HbcBody.HeldBy.CALL, call.offset, it, null) }
        }
        // Also the first one of a builtin, `{a: b}` of `{a: b, ...c}`: what is in that object is not known after it.
        for (value in arguments) hold(HbcBody.HeldBy.CALL, call.offset, value, call.objects)
    }

    /** Adds what is in the objects that [value] names. */
    private fun hold(by: HbcBody.HeldBy, index: Int, value: HbcValue, objects: Map<Int, HbcObject>) {
        if (objects.isEmpty()) return
        val seen = HashSet<Int>()
        fun walk(value: HbcValue, isTop: Boolean) {
            for (made in members(value)) {
                if (made !is HbcValue.Made || !seen.add(made.offset)) continue
                for ((key, field) in objects[made.offset]?.fields.orEmpty()) {
                    for (one in members(field)) if (canBeOfModule(one)) held += HbcBody.Held(by, index, one, key.takeIf { isTop })
                    walk(field, false)
                }
            }
        }
        walk(value, true)
    }

    private fun want(value: HbcValue) {
        if (value is HbcValue.Made) named[value.offset] = 0
    }

    private fun count(fact: HbcFact) {
        val objects = when (fact) {
            is HbcFact.Call -> fact.objects
            is HbcFact.Return -> fact.objects
            is HbcFact.SlotWrite -> fact.objects
            is HbcFact.PropertyWrite -> fact.objects
            is HbcFact.Child, is HbcFact.Scope, is HbcFact.Lost -> return
        }
        fun see(value: HbcValue) {
            for (one in members(value)) {
                // Reading a property of it is harmless, but what was read can be an object inside it.
                val base = if (one is HbcValue.Path) one.base else one
                if (base is HbcValue.Made) named.computeIfPresent(base.offset) { _, n -> n + 1 }
                if (base is HbcValue.Closure) closures.merge(base.function, 1, Int::plus)
            }
        }
        when (fact) {
            is HbcFact.Call -> {
                see(fact.callee)
                fact.arguments?.forEach(::see)
            }
            is HbcFact.Return -> see(fact.value)
            is HbcFact.SlotWrite -> see(fact.value)
            is HbcFact.PropertyWrite -> {
                see(fact.target)
                see(fact.value)
            }
            is HbcFact.Child, is HbcFact.Scope, is HbcFact.Lost -> Unit
        }
        for (content in objects.values) content.fields.values.forEach(::see)
    }

    /** The name of the global function that [call] calls, if it ends in `__d`. */
    private fun defineOf(call: HbcFact.Call): String? {
        val path = call.callee as? HbcValue.Path ?: return null
        val name = (path.keys.singleOrNull() as? HbcKey.Name)?.text ?: return null
        return name.takeIf { path.base == HbcValue.Global && it.endsWith("__d") }
    }

    private fun call(fact: HbcFact.Call) {
        val name = defineOf(fact)
        val arguments = fact.arguments
        if (name != null) {
            val map = arguments?.getOrNull(3) as? HbcValue.Made
            // A factory or an array that something else in the function names can be called or changed there.
            val factory = arguments?.getOrNull(1)?.takeUnless { it is HbcValue.Closure && closures[it.function] != 1 }
            defines += HbcBody.Define(
                name,
                factory ?: HbcValue.Unknown,
                arguments?.getOrNull(2) ?: HbcValue.Unknown,
                map?.takeIf { named[it.offset] == 1 }?.let { fact.objects[it.offset] },
            )
        }
        val property = property(fact)
        if (property != null) writes += property
        arguments?.forEachIndexed { i, value -> if (property == null || i != 1) give(value) }
        contents(fact.objects)
    }

    /** `Object.defineProperty(target, 'key', {...})` as a write. */
    private fun property(fact: HbcFact.Call): HbcBody.Write? {
        val path = fact.callee as? HbcValue.Path ?: return null
        val names = path.keys.map { (it as? HbcKey.Name)?.text }
        val arguments = fact.arguments ?: return null
        if (path.base != HbcValue.Global || names != listOf("Object", "defineProperty") || arguments.size < 4) return null
        val key = (arguments[2] as? HbcValue.Text)?.let { file.strings[it.string] }?.takeIf { it.length <= MAX_NAME }
            ?.let { HbcKey.Name(it.text(), it.index) }
        val descriptor = (arguments[3] as? HbcValue.Made)?.let { fact.objects[it.offset] }?.takeIf { it.complete }
        val fields = descriptor?.fields.orEmpty().entries.associate { (it.key as? HbcKey.Name)?.text to it.value }
        val getter = (fields["get"] as? HbcValue.Closure)?.function ?: -1
        val value = if ("get" in fields) HbcValue.Unknown else fields["value"] ?: HbcValue.Unknown
        return HbcBody.Write(arguments[1], key, value, getter)
    }

    private fun give(value: HbcValue) {
        for (one in members(value)) if (canBeParameter(one)) given += one
    }

    private fun contents(objects: Map<Int, HbcObject>) {
        for (content in objects.values) content.fields.values.forEach(::give)
    }

    /** The bodies of a helper without `-O` keep the parameter in a variable first. */
    private fun isInterop(returned: Set<HbcValue>): Boolean {
        val harmless = facts.all {
            it is HbcFact.Return || it is HbcFact.Scope || it is HbcFact.SlotWrite && it.scope is HbcScope.Own
        }
        val made = returned.filterIsInstance<HbcValue.Made>().singleOrNull()
        if (!harmless || returned.size != 2 || PARAMETER !in returned || made == null) return false
        return facts.filterIsInstance<HbcFact.Return>().mapNotNull { it.objects[made.offset] }.all { content ->
            val field = content.fields.entries.singleOrNull()
            content.complete && content.elements.isEmpty() && (field?.key as? HbcKey.Name)?.text == "default" &&
                field.value == PARAMETER
        }
    }

    private companion object {
        const val MAX_NAME = 1000
        val PARAMETER = HbcValue.Param(1)

        /** Whether it can be what `require` gave, or a part of that. */
        fun canBeOfModule(value: HbcValue): Boolean = value is HbcValue.Slot || value is HbcValue.Path || value is HbcValue.Result

        /** Whether it can be the `module`, `exports` or `dependencyMap` of a module, or its `module.exports`. */
        fun canBeParameter(value: HbcValue): Boolean = when (value) {
            is HbcValue.Param -> value.number in 5..7
            is HbcValue.Slot -> true
            is HbcValue.Path ->
                (value.keys.singleOrNull() as? HbcKey.Name)?.text == "exports" && canBeParameter(value.base)
            else -> false
        }
    }
}
