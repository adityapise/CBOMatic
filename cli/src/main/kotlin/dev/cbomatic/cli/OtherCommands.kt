package dev.cbomatic.cli

import com.github.ajalt.clikt.core.CliktCommand
import com.github.ajalt.clikt.core.Context
import com.github.ajalt.clikt.core.ProgramResult
import com.github.ajalt.clikt.parameters.arguments.argument
import com.github.ajalt.clikt.parameters.options.default
import com.github.ajalt.clikt.parameters.options.option
import dev.cbomatic.api.ActionOwner
import dev.cbomatic.engine.policy.LoadedPack
import dev.cbomatic.engine.policy.Rule
import dev.cbomatic.engine.policy.RuleYamlLoader
import dev.cbomatic.engine.runner.UsageException
import dev.cbomatic.outputs.sanitise.Sanitiser
import dev.cbomatic.outputs.schema.CdxValidator
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path

/** `cbomatic validate <cbom.json> [--spec 1.7]` (A.6): offline schema check against the bundled 1.7.2 schemas. */
public class ValidateCommand(private val console: CliConsole, private val cwd: Path) : CliktCommand(name = "validate") {
    private val file: String by argument("cbom.json", help = "CycloneDX JSON file")
    private val spec: String by option("--spec", metavar = "1.7", help = "CycloneDX version (only 1.7 in v0.1)").default(ScanPlanner.SPEC)

    override fun help(context: Context): String = "Check a CBOM against the bundled CycloneDX 1.7.2 schemas (offline)."

    override fun run() {
        if (spec != ScanPlanner.SPEC) ScanPlanner.bad("--spec", "only 1.7 is supported in v0.1")
        val path = cwd.resolve(file)
        val name = Sanitiser.terminal(path.fileName?.toString().orEmpty())
        if (!Files.isRegularFile(path) || !Files.isReadable(path)) throw UsageException(ErrorCatalogue.E014, name)
        val errors = try {
            CdxValidator().validate(path)
        } catch (_: IOException) {
            throw UsageException(ErrorCatalogue.E014, name)
        }
        if (errors.singleOrNull()?.keyword == CdxValidator.KEYWORD_JSON) throw UsageException(ErrorCatalogue.E014, name)
        if (errors.isEmpty()) {
            console.out("VALID $name (CycloneDX 1.7.2 schemas)")
            return
        }
        console.out("INVALID $name")
        errors.take(MAX_LINES).forEach { console.out("  ${Sanitiser.terminal(it.instanceLocation)}: ${it.message}") }
        throw ProgramResult(1)
    }

    private companion object {
        const val MAX_LINES = 50
    }
}

/** `cbomatic policy list|show` (cut item 14). */
public class PolicyCommand : CliktCommand(name = "policy") {
    override fun help(context: Context): String = "List the rules of a rule pack or show one rule."

    override fun run(): Unit = Unit
}

/** Loads `--policy default|PATH` for the policy commands; a bad pack is `CBM-E011` (exit 2). */
private fun loadPack(option: String, cwd: Path): LoadedPack =
    if (option == RuleYamlLoader.DEFAULT) RuleYamlLoader.bundled() else RuleYamlLoader.fromPath(cwd.resolve(option))

private fun ActionOwner.text(): String = name.lowercase().replace('_', '-')

/** `cbomatic policy list [--policy PATH]`: pack header, then one row per rule sorted by ID (A.6). */
public class PolicyListCommand(private val console: CliConsole, private val cwd: Path) : CliktCommand(name = "list") {
    private val policy: String by option("--policy", metavar = "PATH", help = "Rule pack (default: the bundled pack)").default(RuleYamlLoader.DEFAULT)

    override fun help(context: Context): String = "List the rules: ID, status, severity, action owner, enabled."

    override fun run() {
        val pack = loadPack(policy, cwd)
        val ref = pack.ref
        console.out("pack ${Sanitiser.terminal(ref.id)} ${Sanitiser.terminal(ref.version)} (${ref.date}, review by ${ref.reviewBy})")
        val rows = pack.pack.rules.sortedBy { it.id }.map { r -> row(r) }
        val widths = (0 until COLUMNS - 1).map { c -> rows.maxOfOrNull { it[c].length } ?: 0 }
        rows.forEach { cells ->
            console.out(cells.mapIndexed { i, c -> if (i < COLUMNS - 1) c.padEnd(widths[i]) else c }.joinToString("  "))
        }
    }

    private fun row(r: Rule): List<String> = listOf(
        Sanitiser.terminal(r.id),
        r.status?.name ?: NONE,
        r.severity?.name ?: NONE,
        r.actionOwner?.text() ?: NONE,
        if (r.enabled) "enabled" else "disabled",
    )

    private companion object {
        const val COLUMNS = 5
        const val NONE = "-"
    }
}

/** `cbomatic policy show <RULE-ID> [--policy PATH]`: the rule's YAML as in the pack, then `sources:` (A.6). */
public class PolicyShowCommand(private val console: CliConsole, private val cwd: Path) : CliktCommand(name = "show") {
    private val id: String by argument("RULE-ID", help = "Rule ID, e.g. QV-RSA")
    private val policy: String by option("--policy", metavar = "PATH", help = "Rule pack (default: the bundled pack)").default(RuleYamlLoader.DEFAULT)

    override fun help(context: Context): String = "Show one rule exactly as written in the rule pack."

    override fun run() {
        val pack = loadPack(policy, cwd)
        val rule = pack.pack.rules.firstOrNull { it.id == id }
            ?: throw UsageException(ErrorCatalogue.E015, id)
        val text = if (policy == RuleYamlLoader.DEFAULT) {
            RuleYamlLoader::class.java.getResourceAsStream(RuleYamlLoader.DEFAULT_RESOURCE)?.use { String(it.readBytes(), Charsets.UTF_8) }.orEmpty()
        } else {
            String(Files.readAllBytes(cwd.resolve(policy)), Charsets.UTF_8)
        }
        RuleText.extract(text, rule.id).forEach { console.out(Sanitiser.terminalText(it)) }
        console.out("sources:")
        rule.sources.forEach { console.out("  - ${Sanitiser.terminal(it)}") }
    }
}

/** Cuts one rule's YAML block out of a pack file: from its `- id: <ID>` line to the next item at the same indent. */
public object RuleText {
    public fun extract(packText: String, id: String): List<String> {
        val lines = packText.replace("\r\n", "\n").split('\n')
        val start = lines.indexOfFirst { idLine(it)?.second == id }
        if (start < 0) return emptyList()
        val indent = idLine(lines[start])?.first ?: return emptyList()
        val out = mutableListOf(lines[start])
        for (line in lines.drop(start + 1)) {
            val lead = line.length - line.trimStart().length
            val content = line.isNotBlank() && !line.trimStart().startsWith("#")
            if (content && lead <= indent) break
            out += line
        }
        return out.dropLastWhile { it.isBlank() || it.trimStart().startsWith("#") }
    }

    private val idPattern = Regex("^(\\s*)- id:\\s*\"?([A-Za-z0-9-]+)\"?\\s*(#.*)?$")

    private fun idLine(line: String): Pair<Int, String>? = idPattern.matchEntire(line)?.let { it.groupValues[1].length to it.groupValues[2] }
}

/** `cbomatic version` (A.6): five lines. */
public class VersionCommand(private val console: CliConsole) : CliktCommand(name = "version") {
    override fun help(context: Context): String = "Show the tool, rule pack, pin-db, registry and identity-scheme versions."

    override fun run() {
        val pack = RuleYamlLoader.bundled().ref
        console.out("CBOMatic ${ToolIdentity.version}")
        console.out("rule pack default ${pack.version} (${pack.date})")
        console.out("pin-db ${ToolIdentity.pinDbDate ?: "none"}")
        console.out("cryptography-defs ${ToolIdentity.registryDate}")
        console.out("identity scheme ${ToolIdentity.IDENTITY_SCHEME}")
    }
}

/** `cbomatic init-supplement`: a v0.1 stub only (Appendix I #7). */
public class InitSupplementCommand(private val console: CliConsole) : CliktCommand(name = "init-supplement") {
    override fun help(context: Context): String = "Arrives in v0.2; copy examples/supplement.example.yaml instead."

    override fun run() {
        console.out(MESSAGE)
        throw ProgramResult(2)
    }

    public companion object {
        public const val MESSAGE: String = "init-supplement arrives in v0.2; copy examples/supplement.example.yaml"
    }
}
