package dev.cbomatic.tools.hermes

import java.nio.file.Path
import java.security.MessageDigest
import kotlin.io.path.readBytes
import kotlin.io.path.writeText

/** The `BytecodeList.def` of each bytecode version that is read, with the SHA-256 it must have. */
internal val HERMES_LISTS: Map<Int, String> = mapOf(
    96 to "62bfc95c5ab7d96bc58c31f1a9faa8772afb9500d5f87e541c8a3623645f1a85",
    98 to "0fb3a6b977fbf327f8bf019e7f78690e838cdb06c5d6ae1919e2fff3147448e7",
    99 to "e563431c40f75b584f8e65ab2c1d09879adc074bd0fc9f70281afdfb83eca483",
)

/**
 * Operands whose kind the comment of the list states but no `OPERAND_*_ID` line declares: (opcode, operand from 1).
 * `DefineOwnById` is `Arg1[stringtable[Arg4]] = Arg2`; `CallDirectLongIndex` is `CallDirect` with a 32-bit function
 * index, and the comments of the class opcodes of 98 and 99 say "is index in the function table". Without them a
 * property name, a called function or a class constructor would be taken for a number.
 */
private val UNDECLARED: Map<Pair<String, Int>, String> = mapOf(
    ("DefineOwnById" to 4) to "string",
    ("CallDirectLongIndex" to 3) to "function",
    ("CreateBaseClass" to 4) to "function",
    ("CreateBaseClassLongIndex" to 4) to "function",
    ("CreateDerivedClass" to 5) to "function",
    ("CreateDerivedClassLongIndex" to 5) to "function",
)

private val OPERAND_TYPES = setOf("Reg8", "Reg32", "UInt8", "UInt16", "UInt32", "Addr8", "Addr32", "Imm32", "Double")

/** Macros that say nothing about numbers or operands. */
private val IGNORED = setOf(
    "DEFINE_JUMP_LONG_VARIANT", "DEFINE_RET_TARGET", "DEFINE_VALUE_BUFFER_USER", "ASSERT_EQUAL_LAYOUT1",
    "ASSERT_EQUAL_LAYOUT2", "ASSERT_EQUAL_LAYOUT3", "ASSERT_EQUAL_LAYOUT4", "ASSERT_MONOTONE_INCREASING",
)

internal class Opcode(val name: String, val operands: MutableList<String>)

/**
 * The opcodes of one list, in the order that gives them their numbers. Understands only what the three lists use; any
 * other macro or preprocessor condition stops it, so that no opcode can be missed or numbered wrongly in silence.
 */
internal fun parseBytecodeList(text: String): List<Opcode> {
    val code = text.replace("\r\n", "\n")
        .replace(Regex("""/\*.*?\*/""", RegexOption.DOT_MATCHES_ALL), " ")
        .replace(Regex("""//[^\n]*"""), "")
        .replace("\\\n", " ")
    val kept = StringBuilder()
    // One entry per open condition: whether its lines are left out.
    val conditions = ArrayDeque<Boolean>()
    for (line in code.lines().map { it.trim() }) {
        val words = line.removePrefix("#").trim().split(Regex("\\s+"))
        when {
            !line.startsWith("#") -> if (true !in conditions) kept.appendLine(line)
            words[0] == "define" || words[0] == "undef" -> Unit
            // Default definitions of macros: only `#define` lines follow, which are left out anyway.
            words[0] == "ifndef" -> conditions.addLast(false)
            // The WebAssembly opcodes are not in the compiler that ships with React Native.
            words == listOf("ifdef", "HERMES_RUN_WASM") -> conditions.addLast(true)
            words[0] == "endif" && conditions.isNotEmpty() -> conditions.removeLast()
            else -> error("unknown preprocessor line: $line")
        }
    }
    check(conditions.isEmpty()) { "condition not closed" }

    val opcodes = mutableListOf<Opcode>()
    val kinds = mutableListOf<Triple<String, Int, String>>()
    val call = Regex("""\s*(\w+)\s*\(([^()]*)\)""")
    val body = kept.toString().trimEnd()
    var at = 0
    while (at < body.length) {
        val match = call.matchAt(body, at) ?: error("not understood: ${body.substring(at).trim().take(80)}")
        at = match.range.last + 1
        val macro = match.groupValues[1]
        val args = match.groupValues[2].split(',').map { it.trim() }
        fun add(name: String, operands: List<String>) {
            check(operands.all { it in OPERAND_TYPES }) { "unknown operand type: $name $operands" }
            opcodes += Opcode(name, operands.toMutableList())
        }
        fun jump(registers: Int) {
            check(args.size == 1) { "$macro takes one name" }
            add(args[0], listOf("Addr8") + List(registers) { "Reg8" })
            add(args[0] + "Long", listOf("Addr32") + List(registers) { "Reg8" })
        }
        when {
            macro.matches(Regex("DEFINE_OPCODE_[0-6]")) -> {
                check(args.size == 1 + macro.last().digitToInt()) { "wrong number of operands: ${match.value.trim()}" }
                add(args[0], args.drop(1))
            }
            macro == "DEFINE_JUMP_1" -> jump(0)
            macro == "DEFINE_JUMP_2" -> jump(1)
            macro == "DEFINE_JUMP_3" -> jump(2)
            macro == "DEFINE_OPERAND_TYPE" -> check(args[0] in OPERAND_TYPES) { "unknown operand type: ${args[0]}" }
            macro == "OPERAND_STRING_ID" -> kinds += Triple(args[0], args[1].toInt(), "string")
            macro == "OPERAND_FUNCTION_ID" -> kinds += Triple(args[0], args[1].toInt(), "function")
            macro == "OPERAND_BIGINT_ID" -> kinds += Triple(args[0], args[1].toInt(), "bigint")
            macro in IGNORED -> Unit
            else -> error("unknown macro: $macro")
        }
    }

    val byName = opcodes.associateBy { it.name }
    check(byName.size == opcodes.size && opcodes.size <= 256) { "names must be unique and fit one byte" }
    UNDECLARED.forEach { (key, kind) ->
        if (key.first in byName && kinds.none { it.first == key.first && it.second == key.second }) {
            kinds += Triple(key.first, key.second, kind)
        }
    }
    for ((name, number, kind) in kinds) {
        val opcode = byName[name] ?: error("operand of an unknown opcode: $name")
        val type = opcode.operands[number - 1]
        check(type == "UInt8" || type == "UInt16" || type == "UInt32") { "$name operand $number is $type" }
        opcode.operands[number - 1] = "$type:$kind"
    }
    return opcodes
}

/** The resource `cbomatic/hermes/opcodes.txt` from [vendored]`/<version>/BytecodeList.def`. */
internal fun generateHermesOpcodes(vendored: Path): String = buildString {
    append("# Generated by :tools:generateHermesOpcodes from the BytecodeList.def files of facebook/hermes\n")
    append("# (Copyright (c) Meta Platforms, Inc. and affiliates; MIT licence). Do not edit.\n")
    append("# version <bytecode version>, then: <number> <name> <operand type>[:string|function|bigint] ...\n")
    for ((version, hash) in HERMES_LISTS) {
        val bytes = vendored.resolve("$version").resolve("BytecodeList.def").readBytes()
        val actual = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        check(actual == hash) { "BytecodeList.def of $version has SHA-256 $actual, expected $hash" }
        append("version ").append(version).append('\n')
        parseBytecodeList(bytes.toString(Charsets.UTF_8)).forEachIndexed { number, opcode ->
            append(number).append(' ').append(opcode.name)
            opcode.operands.forEach { append(' ').append(it) }
            append('\n')
        }
    }
}

/** `generateHermesOpcodes <vendorDir> <output>`. */
public fun main(args: Array<String>) {
    require(args.size == 2) { "usage: generateHermesOpcodes <vendorDir> <output>" }
    Path.of(args[1]).writeText(generateHermesOpcodes(Path.of(args[0])), Charsets.UTF_8)
}
