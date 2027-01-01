package dev.cbomatic.analyzers.hermes

/** An argument of a call, or the object a method is called on, as far as [HbcCallRules] needs it. */
internal class HbcArgument(
    val value: HbcValue,
    /** What its object literal holds, of the names a rule asks for; null if it is none. */
    val options: HbcOptions? = null,
    /** The call that made it, in the same function. */
    val source: HbcSource? = null,
)

/** The properties of an object at the time of a call. */
internal class HbcOptions(
    /** Those with a value, [HbcValue.Unknown] if that is not known. */
    val fields: Map<String, HbcArgument>,
    /** False: it may have others. */
    val complete: Boolean,
)

/** A call that made a value. [arguments] are those after `this`; null if they are not known. */
internal class HbcSource(
    val callee: HbcValue,
    val kind: HbcCallKind,
    val arguments: List<HbcArgument>?,
    /** Nothing in the function changes the value or hands it on, except [readers]. */
    val isUntouched: Boolean,
    /** What the calls named like one of [HbcCallRules.READERS] call that get it. */
    val readers: List<HbcValue>,
    /** The names of the methods that are called on it. */
    val methods: Set<String>,
)

/** A call that [HbcCallRules] looks at when the modules are known. */
internal class HbcCandidate(
    val function: Int,
    val offset: Int,
    val callee: HbcValue,
    /** Those after `this`; null if they are not known. */
    val arguments: List<HbcArgument>?,
    /** What the method is called on, if a call made it. */
    val self: HbcSource?,
)

/**
 * Keeps the calls whose last property name is one of [wanted], out of the facts of one function after the other. Which
 * library they go to is not known then. The facts are not kept: of each argument only what a rule can ask for.
 */
internal class HbcCandidates(private val wanted: Set<String>, private val limit: Int = MAX) {
    val found = ArrayList<HbcCandidate>()

    /**
     * Calls of a function by a name of its own and with a text as second argument, as `hmac(text, "key")`: of all others of
     * this kind only the name matters, which [HbcLibraries.calls] has. They have the same limit.
     */
    val bare = ArrayList<HbcCandidate>()

    /** Some of [bare] were left out at the limit. */
    var isBareLeft = false
        private set

    /** How many were left out at the limit. */
    var left = 0
        private set

    fun see(facts: HbcFunctionFacts) {
        val calls = facts.facts.filter { it is HbcFact.Call && (isWanted(it) || isBare(it)) }
        if (calls.isEmpty()) return
        val body by lazy(LazyThreadSafetyMode.NONE) { Body(facts.facts) }
        for (call in calls) {
            call as HbcFact.Call
            if (!isWanted(call)) {
                val room = minOf(facts.functions.size, limit - bare.size)
                if (room < facts.functions.size) isBareLeft = true
                if (room == 0) continue
                val arguments = body.arguments(call)
                for (i in 0 until room) bare += HbcCandidate(facts.functions[i], call.offset, call.callee, arguments, null)
                continue
            }
            val room = minOf(facts.functions.size, limit - found.size)
            left += facts.functions.size - room
            if (room == 0) continue
            val callee = call.callee as HbcValue.Path
            val arguments = body.arguments(call)
            val self = body.source(callee.base, withOptions = true)
            for (i in 0 until room) found += HbcCandidate(facts.functions[i], call.offset, callee, arguments, self)
        }
    }

    private fun isWanted(call: HbcFact.Call): Boolean = last(call) in wanted

    /** `const hmac = require("crypto-js/hmac-sha1")`, or the same as the default of an import. */
    private fun isBare(call: HbcFact.Call): Boolean = call.kind == HbcCallKind.CALL && call.arguments?.getOrNull(2) is HbcValue.Text &&
        (call.callee is HbcValue.Slot || call.callee is HbcValue.Result || last(call) == "default")

    /** What the calls of one function make, and what happens to it there. */
    private class Body(facts: List<HbcFact>) {
        private val calls = HashMap<Int, HbcFact.Call>()
        private val touched = HashSet<Int>()
        private val readers = HashMap<Int, MutableList<HbcValue>>()
        private val methods = HashMap<Int, MutableSet<String>>()

        /** A call got something that is not known: it can be any value. */
        private var allTouched = false

        init {
            for (fact in facts) {
                when (fact) {
                    is HbcFact.Call -> see(fact)
                    is HbcFact.Return -> touch(fact.value, fact.objects)
                    is HbcFact.SlotWrite -> touch(fact.value, fact.objects)
                    is HbcFact.PropertyWrite -> {
                        touch(fact.target, fact.objects)
                        touch(fact.value, fact.objects)
                    }
                    is HbcFact.Child, is HbcFact.Scope, is HbcFact.Lost -> Unit
                }
            }
        }

        private fun see(call: HbcFact.Call) {
            calls[call.offset] = call
            val arguments = call.arguments
            if (arguments == null) allTouched = true
            val path = call.callee as? HbcValue.Path
            val made = path?.base as? HbcValue.Result
            if (made != null) {
                if (path.keys.size == 1 && name(path.keys[0]) != null) {
                    methods.getOrPut(made.offset) { HashSet() } += name(path.keys[0])!!
                } else {
                    touched += made.offset
                }
            } else if (path == null) {
                touch(call.callee, emptyMap())
            }
            if (last(call) in HbcCallRules.READERS) return read(call)
            arguments?.forEachIndexed { i, value -> if (i > 0 || value != made) one(value) }
            for (content in call.objects.values) content.fields.values.forEach(::one)
        }

        /** The arguments of [call] and what their objects hold are read by it, if it is the library's. */
        private fun read(call: HbcFact.Call) {
            fun add(value: HbcValue) {
                if (value !is HbcValue.Result) return one(value)
                val all = readers.getOrPut(value.offset) { ArrayList(1) }
                if (all.size == MAX_READERS) touched += value.offset else if (call.callee !in all) all += call.callee
            }
            call.arguments?.drop(1)?.forEach(::add)
            for (content in call.objects.values) content.fields.values.forEach(::add)
        }

        private fun touch(value: HbcValue, objects: Map<Int, HbcObject>) {
            one(value)
            for (content in objects.values) content.fields.values.forEach(::one)
        }

        private fun one(value: HbcValue) {
            for (v in (value as? HbcValue.OneOf)?.values ?: setOf(value)) {
                val base = if (v is HbcValue.Path) v.base else v
                if (base is HbcValue.Result) touched += base.offset
            }
        }

        /** With [withOptions] also what the objects given to the call hold. */
        fun source(value: HbcValue, withOptions: Boolean = false): HbcSource? {
            val made = (value as? HbcValue.Result)?.offset ?: return null
            val call = calls[made] ?: return null
            val arguments = call.arguments?.drop(1)?.take(MAX_SOURCE_ARGUMENTS)?.map {
                HbcArgument(it, if (withOptions) options(it, call.objects) { null } else null)
            }
            return HbcSource(
                call.callee, call.kind, arguments, !allTouched && made !in touched, readers[made].orEmpty(), methods[made].orEmpty(),
            )
        }

        fun arguments(call: HbcFact.Call): List<HbcArgument>? = call.arguments?.drop(1)?.take(MAX_ARGUMENTS)?.map { value ->
            HbcArgument(value, options(value, call.objects) { source(it) }, source(value))
        }

        private fun options(value: HbcValue, objects: Map<Int, HbcObject>, source: (HbcValue) -> HbcSource?): HbcOptions? {
            val content = (value as? HbcValue.Made)?.let { objects[it.offset] } ?: return null
            val fields = HashMap<String, HbcArgument>()
            for (key in KEYS) content.fields[key]?.let { fields[key.text] = HbcArgument(it, source = source(it)) }
            return HbcOptions(fields, content.complete && content.elements.isEmpty())
        }
    }

    companion object {
        /** More than the calls of this kind in any app we know, and little enough to hold. */
        const val MAX = 20_000
        private const val MAX_ARGUMENTS = 6
        private const val MAX_SOURCE_ARGUMENTS = 2
        private const val MAX_READERS = 16
        private val KEYS = listOf("mode", "padding", "iv", "kdf", "hasher", "iterations", "bits", "default_key_size", "key").map { HbcKey.Name(it, -1) }

        fun name(key: HbcKey?): String? = (key as? HbcKey.Name)?.text

        fun last(call: HbcFact.Call): String? = (call.callee as? HbcValue.Path)?.let { name(it.keys.lastOrNull()) }
    }
}
