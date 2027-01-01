package dev.cbomatic.analyzers.hermes

/**
 * Finds Babel's `_interopRequireWildcard`, which a file has for `import * as X` and for `import X, {Y}`: with one such
 * import the compiler puts it into the code of the module, with more it stays a function. Both are found only if every
 * instruction is the same as in what the real tools write; registers, jump distances and places in tables may differ, but
 * each register must have the same part throughout. Like [HbcCodePrint] it is no protection against forgery.
 */
internal class HbcImportHelpers(private val file: HbcFile, private val budget: HbcBudget) {
    /** The helper is from byte [start] until [end] of the body, makes the new object at [made] and asks its cache at [cached]. */
    class Inlined(val start: Int, val end: Int, val made: Int, val cached: Int)

    private class Window(first: HbcInstruction) {
        val code = arrayListOf(first)
        val literals = arrayListOf<HbcConstant?>(null)
        var end = Int.MAX_VALUE
    }

    private val esModule = file.strings.filter { it.length == ES_MODULE.length && it.text() == ES_MODULE }.mapTo(HashSet()) { it.index }
    private val known = INLINED[file.version].orEmpty()
    private var previous: HbcInstruction? = null
    private var open = ArrayList<Window>()
    private var found = ArrayList<Inlined>()
    private var seen = false

    /** The prints of what has the names of the helper but is not known, for the tests. */
    val unknown = java.util.TreeSet<String>()

    fun add(instruction: HbcInstruction, literal: HbcConstant?) {
        val before = previous
        previous = instruction
        if (open.isNotEmpty()) {
            budget.charge(open.size)
            val done = open.filter { instruction.offset >= it.end }
            open.removeAll(done.toSet())
            done.forEach(::check)
            for (window in open) {
                window.code += instruction
                window.literals += literal
            }
            open.removeAll { it.code.size == HEAD && !hasEnd(it) }
        }
        if (before != null && before.opcode.name.startsWith("JmpFalse") && isRead(instruction)) {
            open += Window(before).also {
                it.code += instruction
                it.literals += literal
            }
        }
    }

    /** The last body has one that is not known. */
    var hasUnknown = false
        private set

    /** What the body that ends here has. */
    fun take(): List<Inlined> {
        open.forEach { if (it.end != Int.MAX_VALUE) check(it) }
        hasUnknown = seen
        seen = false
        previous = null
        open = ArrayList()
        return found.also { found = ArrayList() }
    }

    private fun isRead(instruction: HbcInstruction) = instruction.opcode.name.startsWith("GetById") &&
        instruction.opcode.operands.indices.any { i ->
            instruction.opcode.operands[i].kind == HbcOperandKind.STRING && instruction.operand(i).toInt() in esModule
        }

    /** `if (e && e.__esModule) return e;`: the fourth instruction jumps to the end. */
    private fun hasEnd(window: Window): Boolean {
        val jump = window.code.last()
        if (!jump.opcode.name.startsWith("JmpTrue")) return false
        window.end = jump.target(0)
        return window.end - jump.offset in 1..MAX_BYTES
    }

    private fun check(window: Window) {
        val print = codePrint(window) ?: return
        if (print !in known) {
            if (window.code.any { code -> code.opcode.operands.indices.any { text(code, it) == "WeakMap" } }) {
                unknown += "${file.version} inlined $print"
                seen = true
            }
            return
        }
        val made = window.code.first { it.opcode.name.startsWith("NewObject") }.offset
        val cached = window.code.last { it.opcode.name.startsWith("Call") }.offset
        found += Inlined(window.code.first().offset, window.end, made, cached)
    }

    private fun text(code: HbcInstruction, operand: Int): String? {
        if (code.opcode.operands[operand].kind != HbcOperandKind.STRING) return null
        return file.strings[code.operand(operand).toInt()].takeIf { it.length <= MAX_TEXT }?.text()
    }

    private fun codePrint(window: Window): String? {
        val places = window.code.withIndex().associate { (i, code) -> code.offset to i } + (window.end to window.code.size)
        val registers = HashMap<Long, Int>()
        var print = 0L
        fun see(value: String) {
            budget.charge(1)
            print = HbcCodePrint.mix(print * HbcCodePrint.FACTOR + HbcCodePrint.hash(value))
        }
        for ((i, code) in window.code.withIndex()) {
            val name = HbcCodePrint.plain(code.opcode.name)
            see(name)
            code.opcode.operands.forEachIndexed { number, operand ->
                val value = code.operand(number)
                when {
                    operand.kind == HbcOperandKind.STRING -> see(text(code, number) ?: return null)
                    operand.kind != HbcOperandKind.VALUE -> return null
                    operand.type == HbcOperandType.REG8 || operand.type == HbcOperandType.REG32 -> see("r${registers.getOrPut(value) { registers.size }}")
                    operand.type == HbcOperandType.ADDR8 || operand.type == HbcOperandType.ADDR32 -> see("to ${places[code.target(number)] ?: return null}")
                    // A place in a cache, or in a table whose content is seen below.
                    "ById" in name || "WithBuffer" in name -> Unit
                    else -> see("$value")
                }
            }
            when (val literal = window.literals[i]) {
                null -> Unit
                is HbcConstant.ObjectOf -> (literal.keys + literal.values).forEach {
                    see(if (it is HbcLiteral.Text) file.strings[it.string].takeIf { text -> text.length <= MAX_TEXT }?.text() ?: return null else "$it")
                }
                else -> return null
            }
        }
        return print.toULong().toString(16)
    }

    companion object {
        private const val ES_MODULE = "__esModule"
        private const val HEAD = 4
        private const val MAX_BYTES = 600
        private const val MAX_TEXT = 100

        /**
         * Of each bytecode version, the prints of what our three pinned compilers make of the helper of Babel 7.26.10
         * (`js-libraries/metro/`): one for all modules of all real bundles.
         */
        private val INLINED: Map<Int, Set<String>> =
            mapOf(96 to setOf("9416ac3ba44c0761"), 98 to setOf("3a407bfe6e4ce002"), 99 to setOf("6fff2765842bdf63"))

        /** The same for the helper as a function, by [HbcCodePrint.takeLoose]: from its text in the real bundles (`app/rules.js`). */
        val FUNCTIONS: Map<Int, Set<String>> =
            mapOf(96 to setOf("bf3b8233b236e13c"), 98 to setOf("5b2ef4a210ecbf5b"), 99 to setOf("5b2ef4a210ecbf5b"))
    }
}
