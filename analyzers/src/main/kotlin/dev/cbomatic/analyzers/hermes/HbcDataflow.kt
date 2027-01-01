package dev.cbomatic.analyzers.hermes

import java.util.TreeMap

public fun interface HbcFactsVisitor {
    public fun visit(facts: HbcFunctionFacts)
}

/**
 * Follows values through each function of a [HbcFile] by itself, from its instructions to a fixpoint: branches, switches
 * and exception handlers. It gives the calls and writes with what is known of their values.
 *
 * A wrong value is worse than none: where the bytecode allows something else, the value is [HbcValue.Unknown]. Two
 * things are taken for granted:
 * - Nobody added a setter for an ordinary name to `Object.prototype` or `Array.prototype`.
 * - A key that is not known is not `__proto__`: after `o[q] = p` a later `o.mode = 'ECB'` is believed, though with
 *   that `q` a setter of `p` could get it.
 *
 * The bytes come from strangers. Every instruction, decoded literal and value looked at in a register or field is a
 * step, and each value of a set is one; [functionSteps] and [fileSteps] limit the steps, and with them time and memory.
 * No more than [functionInstructions] of one body are held. A function over a limit has a reason and no facts. Results
 * are given one body at a time and nothing is kept.
 */
public class HbcDataflow(
    private val file: HbcFile,
    private val functionSteps: Long = FUNCTION_STEPS,
    private val fileSteps: Long = FILE_STEPS,
    private val functionInstructions: Int = 1_000_000,
) {
    /** Of the last [read]: the most steps one function body took, as [functionSteps] counts them. */
    internal var highestFunctionSteps = 0L
        private set

    /** Of the last [read]: the steps that count against [fileSteps]. */
    internal var usedFileSteps = 0L
        private set

    /** The result says which functions could not be read; those are not visited. */
    public fun read(visitor: HbcFactsVisitor): HbcDisassembly {
        // The exception tables and the functions of a body are known only after a pass over the whole file.
        val checked = HbcCode.read(file) { _, _ -> }
        highestFunctionSteps = 0
        usedFileSteps = 0
        Pass(checked, visitor).run()
        return checked
    }

    /** It has an order because the file can choose frame sizes that give all variants one hash code. */
    private data class Variant(val registers: Int, val table: Int) : Comparable<Variant> {
        override fun compareTo(other: Variant): Int = compareValuesBy(this, other, { it.registers }, { it.table })
    }

    private inner class Pass(private val checked: HbcDisassembly, private val visitor: HbcFactsVisitor) {
        private val order = LongArray(file.functions.size) { (file.functions[it].offset.toLong() shl 32) or it.toLong() }
            .also { it.sort() }
        private var next = 0
        private var used = 0L
        private val literals = HbcLiterals(file)
        private val rules = HbcRules.of(file.version)

        private var current: HbcFunction? = null
        private var code = ArrayList<HbcInstruction>()
        private var tooLong = false

        fun run() {
            HbcCode.read(file) { function, instruction ->
                if (current?.index != function.index) {
                    finish()
                    current = function
                }
                if (code.size < functionInstructions) code += instruction else tooLong = true
            }
            finish()
            val empty = file.functions.indices.filter { file.functions[it].size == 0 }
            if (empty.isNotEmpty()) visitor.visit(HbcFunctionFacts(empty, null, emptyList(), 0))
        }

        private fun finish() {
            val body = current ?: return
            val tables = ArrayList<List<HbcHandler>>()
            for ((variant, functions) in variants(body.offset, tables)) {
                if (used >= fileSteps) {
                    visitor.visit(HbcFunctionFacts(functions, HbcFlowError.FILE_LIMIT, emptyList(), 0))
                    continue
                }
                if (tooLong) {
                    visitor.visit(HbcFunctionFacts(functions, HbcFlowError.FUNCTION_LIMIT, emptyList(), 0))
                    continue
                }
                val left = fileSteps - used
                val limit = minOf(functionSteps, left)
                val flow = HbcFlow(file, literals, rules, code, variant.registers, tables[variant.table], limit)
                val facts = flow.run()
                // One step can go far over the limit; the functions after this one keep their share.
                used += minOf(flow.steps, limit)
                highestFunctionSteps = maxOf(highestFunctionSteps, flow.steps)
                val error = when {
                    facts != null -> null
                    limit < functionSteps -> HbcFlowError.FILE_LIMIT
                    else -> HbcFlowError.FUNCTION_LIMIT
                }
                if (error == HbcFlowError.FILE_LIMIT) used = fileSteps
                usedFileSteps = used
                visitor.visit(HbcFunctionFacts(functions, error, facts.orEmpty(), flow.steps))
            }
            code = ArrayList()
            tooLong = false
        }

        /**
         * The functions with the body at [offset] that could be read, by frame size and exception table. The table is an
         * index into [tables], so that a large one that many functions share is read and compared once.
         */
        private fun variants(offset: Int, tables: MutableList<List<HbcHandler>>): Map<Variant, List<Int>> {
            while ((order[next] ushr 32).toInt() < offset) next++
            val found = LinkedHashMap<Variant, MutableList<Int>>()
            val byPlace = HashMap<Int, Int>()
            val byContent = TreeMap<List<HbcHandler>, Int>(TABLES)
            while (next < order.size && (order[next] ushr 32).toInt() == offset) {
                val index = order[next++].toInt()
                val function = file.functions[index]
                if (checked.errors[index] != null || function.size == 0) continue
                val handlers = checked.handlers[index]
                val table = byPlace.getOrPut(if (handlers.isEmpty()) -1 else function.infoOffset) {
                    byContent.getOrPut(handlers.toList()) { tables.size.also { tables += handlers.toList() } }
                }
                found.getOrPut(Variant(function.registers, table)) { mutableListOf() } += index
            }
            return found
        }
    }

    internal companion object {
        /** The default limits of the steps. */
        const val FUNCTION_STEPS: Long = 4_000_000
        const val FILE_STEPS: Long = 200_000_000

        /** An order and no hash code, for the same reason as in [Variant]. */
        private val TABLES = Comparator<List<HbcHandler>> { a, b ->
            var order = a.size.compareTo(b.size)
            var i = 0
            while (order == 0 && i < a.size) {
                order = compareValuesBy(a[i], b[i], { it.start }, { it.end }, { it.target })
                i++
            }
            order
        }
    }
}
