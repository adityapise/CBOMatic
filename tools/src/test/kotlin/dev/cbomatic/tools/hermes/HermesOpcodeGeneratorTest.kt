package dev.cbomatic.tools.hermes

import java.nio.file.Path
import kotlin.io.path.copyTo
import kotlin.io.path.createDirectories
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

class HermesOpcodeGeneratorTest {
    private val repo = Path.of(System.getProperty("cbomatic.repoRoot"))
    private val vendored = repo.resolve("tools/src/main/resources/hermes")
    private val output = repo.resolve("analyzers/src/main/resources/cbomatic/hermes/opcodes.txt")

    @Test
    fun `checked-in opcodes_txt equals a fresh run (run generateHermesOpcodes after changing the lists)`() {
        assertEquals(generateHermesOpcodes(vendored), output.readText().replace("\r\n", "\n"))
    }

    @Test
    fun `each list has its number of opcodes`() {
        val counts = HERMES_LISTS.keys.associateWith { parseBytecodeList(list(it)).size }
        assertEquals(mapOf(96 to 192, 98 to 219, 99 to 220), counts)
    }

    @Test
    fun `jumps give a short and a long opcode and operand kinds are marked`() {
        val opcodes = parseBytecodeList(
            """
            // DEFINE_OPCODE_0(InAComment)
            #ifndef DEFINE_JUMP_1
            #define DEFINE_JUMP_1(name)           \
              DEFINE_OPCODE_1(name, Addr8)        \
              DEFINE_OPCODE_1(name##Long, Addr32)
            #endif
            /// DEFINE_OPCODE_0(InADocComment)
            DEFINE_OPCODE_2(LoadConstString, Reg8, UInt16)
            OPERAND_STRING_ID(LoadConstString, 2)
            DEFINE_JUMP_2(JmpTrue)
            #ifdef HERMES_RUN_WASM
            DEFINE_OPCODE_3(Add32, Reg8, Reg8, Reg8)
            #endif
            ASSERT_MONOTONE_INCREASING(
                JmpTrue,
                JmpTrueLong)
            DEFINE_OPCODE_4(DefineOwnById, Reg8, Reg8, UInt8, UInt16)
            """.trimIndent(),
        )
        assertEquals(
            listOf(
                "LoadConstString Reg8 UInt16:string",
                "JmpTrue Addr8 Reg8",
                "JmpTrueLong Addr32 Reg8",
                "DefineOwnById Reg8 Reg8 UInt8 UInt16:string",
            ),
            opcodes.map { "${it.name} ${it.operands.joinToString(" ")}" },
        )
    }

    @Test
    fun `every operand that a comment calls a string or a function index has that kind`() {
        // A comment block speaks for the opcodes that follow it without a blank line, the long forms included.
        val phrases = mapOf(Regex("""stringtable\[Arg(\d)]""") to "string", Regex("""Arg(\d) is index in the function table""") to "function")
        for (version in HERMES_LISTS.keys) {
            val operands = parseBytecodeList(list(version)).associate { it.name to it.operands }
            val comment = StringBuilder()
            var closed = false
            val checked = mutableSetOf<String>()
            val missing = mutableListOf<String>()
            for (line in list(version).lines().map { it.trim() }) {
                if (line.startsWith("///")) {
                    if (closed) comment.clear()
                    closed = false
                    comment.appendLine(line)
                    continue
                }
                closed = true
                if (line.isEmpty()) comment.clear()
                val name = Regex("""DEFINE_OPCODE_\d\((\w+)""").find(line)?.groupValues?.get(1) ?: continue
                for ((phrase, kind) in phrases) {
                    for (found in phrase.findAll(comment)) {
                        checked += kind
                        val number = found.groupValues[1].toInt()
                        if (!operands.getValue(name)[number - 1].endsWith(":$kind")) missing += "$name $number $kind"
                    }
                }
            }
            assertEquals(setOf("string", "function"), checked, "$version")
            assertEquals(emptyList(), missing, "$version")
        }
    }

    @Test
    fun `anything unknown stops the generator`() {
        for (text in listOf(
            "DEFINE_OPCODE_7(A, Reg8)",
            "DEFINE_JUMP_4(A)",
            "DEFINE_SOMETHING(A)",
            "DEFINE_OPCODE_1(A, Reg16)",
            "DEFINE_OPCODE_2(A, Reg8)",
            "DEFINE_OPCODE_0(A) stray",
            "#ifdef HERMES_OTHER\nDEFINE_OPCODE_0(A)\n#endif",
            "#ifndef X\n#else\n#endif",
            "#ifdef HERMES_RUN_WASM\n",
            "DEFINE_OPCODE_0(A)\nDEFINE_OPCODE_0(A)",
            "OPERAND_STRING_ID(A, 1)",
        )) {
            assertFailsWith<IllegalStateException>(text) { parseBytecodeList(text) }
        }
    }

    @Test
    fun `a changed list is refused`(@TempDir dir: Path) {
        for (version in HERMES_LISTS.keys) {
            val to = dir.resolve("$version").createDirectories().resolve("BytecodeList.def")
            vendored.resolve("$version/BytecodeList.def").copyTo(to)
            if (version == 99) to.writeText(to.readText() + "DEFINE_OPCODE_0(Extra)\n")
        }
        val failure = assertFailsWith<IllegalStateException> { generateHermesOpcodes(dir) }
        assertTrue("SHA-256" in failure.message.orEmpty())
    }

    private fun list(version: Int) = vendored.resolve("$version/BytecodeList.def").readText()
}
