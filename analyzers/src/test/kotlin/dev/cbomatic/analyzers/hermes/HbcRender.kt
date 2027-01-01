package dev.cbomatic.analyzers.hermes

/** The facts of a file as short text, close to the JavaScript, so that a test can say what the source says. */
internal class HbcRender(
    val file: HbcFile,
    functionSteps: Long = 4_000_000,
    fileSteps: Long = 200_000_000,
    functionInstructions: Int = 1_000_000,
) {
    val results = mutableListOf<HbcFunctionFacts>()
    val checked = HbcDataflow(file, functionSteps, fileSteps, functionInstructions).read { results += it }

    private fun text(string: Int) = file.strings[string].text()

    fun name(function: Int): String = text(file.functions[function].name)

    fun facts(function: Int): List<HbcFact> = results.single { function in it.functions }.facts

    fun facts(name: String): List<HbcFact> = facts(file.functions.single { name(it.index) == name }.index)

    /** `callee(this, argument, ...)`, with `new` or `builtin 44` before it. */
    fun calls(facts: List<HbcFact>): List<String> = facts.filterIsInstance<HbcFact.Call>().map { call ->
        val before = when (call.kind) {
            HbcCallKind.CALL -> ""
            HbcCallKind.CONSTRUCT -> "new "
            HbcCallKind.BUILTIN -> "builtin ${call.builtin} "
        }
        val arguments = call.arguments?.joinToString { value(it, call.objects, facts) } ?: "..."
        "$before${value(call.callee, call.objects, facts)}($arguments)"
    }

    fun calls(name: String): List<String> = calls(facts(name))

    fun returns(facts: List<HbcFact>): List<String> =
        facts.filterIsInstance<HbcFact.Return>().map { value(it.value, it.objects, facts) }

    fun returns(name: String): List<String> = returns(facts(name))

    /** `target.key = value`; an object made in the function is `object` as a target. */
    fun writes(facts: List<HbcFact>): List<String> = facts.filterIsInstance<HbcFact.PropertyWrite>().map { write ->
        val target = if (write.target is HbcValue.Made) "object" else value(write.target, write.objects, facts)
        "$target${key(write.key)} = ${value(write.value, write.objects, facts)}"
    }

    fun writes(name: String): List<String> = writes(facts(name))

    fun slots(facts: List<HbcFact>): List<String> = facts.filterIsInstance<HbcFact.SlotWrite>()
        .map { "${scope(it.scope)}[${it.slot}] = ${value(it.value, it.objects, facts)}" }

    private fun scope(scope: HbcScope?) = when (scope) {
        is HbcScope.Own -> "own"
        is HbcScope.Up -> "up${scope.levels}"
        is HbcScope.Held -> "up${scope.levels}[${scope.slot}]+${scope.above}"
        HbcScope.None -> "none"
        null -> "?"
    }

    private fun key(key: HbcKey?) = when (key) {
        is HbcKey.Name -> ".${key.text}"
        is HbcKey.Index -> "[${key.value}]"
        null -> "[?]"
    }

    fun value(value: HbcValue, objects: Map<Int, HbcObject>, facts: List<HbcFact>): String = when (value) {
        HbcValue.Unknown -> "?"
        is HbcValue.Text -> "'${text(value.string)}'"
        is HbcValue.Number -> value.value.toString().removeSuffix(".0")
        is HbcValue.Bool -> value.value.toString()
        HbcValue.Null -> "null"
        HbcValue.Undefined -> "undefined"
        is HbcValue.Closure -> "function ${name(value.function)}"
        is HbcValue.Param -> if (value.number == 0L) "this" else "p${value.number}"
        HbcValue.Global -> "global"
        is HbcValue.Slot -> "${scope(value.scope)}[${value.slot}]"
        is HbcValue.Environment -> "scope ${scope(value.scope)}"
        is HbcValue.Path -> value(value.base, objects, facts) + value.keys.joinToString("") { key(it) }
        is HbcValue.OneOf -> value.values.map { value(it, objects, facts) }.sorted().joinToString(" | ", "<", ">")
        is HbcValue.Result -> {
            val call = facts.filterIsInstance<HbcFact.Call>().single { it.offset == value.offset }
            (if (call.kind == HbcCallKind.CONSTRUCT) "new " else "") + "result(${value(call.callee, call.objects, facts)})"
        }
        is HbcValue.Made -> objects[value.offset]?.let { contents(it, objects, facts) } ?: "deeper"
    }

    /** `{a: 1}` or `[1, 2]`; `...` at the end if there can be more. */
    private fun contents(found: HbcObject, objects: Map<Int, HbcObject>, facts: List<HbcFact>): String {
        val more = if (found.complete) emptyList() else listOf("...")
        val indexes = found.fields.keys.filterIsInstance<HbcKey.Index>().map { it.value }
        if (indexes.size == found.fields.size && indexes.size + found.elements.size > 0) {
            val size = maxOf(found.elements.size.toLong(), (indexes.maxOrNull() ?: -1) + 1)
            val all = (0 until size).map { i -> found[HbcKey.Index(i)]?.let { value(it, objects, facts) } ?: "none" }
            return (all + more).joinToString(", ", "[", "]")
        }
        val fields = found.fields.map { (key, v) -> key(key).removePrefix(".") + ": " + value(v, objects, facts) }.sorted()
        return (fields + more).joinToString(", ", "{", "}")
    }
}
