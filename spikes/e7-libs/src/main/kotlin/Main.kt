package e7

import com.github.ajalt.clikt.core.CliktCommand
import com.github.ajalt.clikt.core.CliktError
import com.github.ajalt.clikt.core.Context
import com.github.ajalt.clikt.core.PrintCompletionMessage
import com.github.ajalt.clikt.core.PrintHelpMessage
import com.github.ajalt.clikt.core.PrintMessage
import com.github.ajalt.clikt.core.ProgramResult
import com.github.ajalt.clikt.core.UsageError
import com.github.ajalt.clikt.core.context
import com.github.ajalt.clikt.core.parse
import com.github.ajalt.clikt.core.subcommands
import com.github.ajalt.clikt.core.terminal
import com.github.ajalt.clikt.parameters.arguments.argument
import com.github.ajalt.clikt.parameters.options.multiple
import com.github.ajalt.clikt.parameters.options.option
import com.github.ajalt.clikt.parameters.options.split
import com.github.ajalt.clikt.parameters.options.versionOption
import com.github.ajalt.mordant.rendering.AnsiLevel
import com.github.ajalt.mordant.terminal.Terminal
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.JsonUnquotedLiteral
import org.snakeyaml.engine.v2.api.LoadSettings
import org.snakeyaml.engine.v2.composer.Composer
import org.snakeyaml.engine.v2.nodes.MappingNode
import org.snakeyaml.engine.v2.nodes.Node
import org.snakeyaml.engine.v2.nodes.ScalarNode
import org.snakeyaml.engine.v2.nodes.SequenceNode
import org.snakeyaml.engine.v2.nodes.Tag
import org.snakeyaml.engine.v2.parser.ParserImpl
import org.snakeyaml.engine.v2.scanner.StreamReader
import org.snakeyaml.engine.v2.api.Load
import java.io.File
import kotlin.system.exitProcess

// ---------------- kotlinx.serialization model (subset of A.4) ----------------
@Serializable
data class Pack(val id: String, val version: String, val date: String, val reviewBy: String)

@Serializable
data class Rule(
    val id: String,
    val kind: String = "asset",
    val enabled: Boolean = true,
    val severity: String? = null,
    val cwe: List<String> = emptyList(),
    @SerialName("status_of_source") val statusOfSource: String? = null,
)

@Serializable
data class RulePack(
    val schemaVersion: Int,
    val pack: Pack,
    val params: Map<String, Long> = emptyMap(),
    val rules: List<Rule>,
)

val strictJson = Json { ignoreUnknownKeys = false; explicitNulls = false; prettyPrint = false }

// ---------------- YAML -> JsonElement ----------------
const val CODE_POINT_LIMIT = 5 * 1024 * 1024

fun loadSettings(): LoadSettings = LoadSettings.builder()
    .setMaxAliasesForCollections(0)
    .setCodePointLimit(CODE_POINT_LIMIT)
    .setAllowDuplicateKeys(false)
    .setAllowRecursiveKeys(false)
    .setLabel("pack")
    .build()

class YamlError(msg: String) : Exception(msg)

/** Compose to a node tree (no object construction, so no custom-tag constructors can run) and convert. */
fun yamlToJson(text: String): JsonElement {
    val settings = loadSettings()
    val composer = Composer(settings, ParserImpl(settings, StreamReader(settings, text)))
    val node = composer.singleNode.orElseThrow { YamlError("empty document") }
    return nodeToJson(node)
}

private val standardTags = setOf(Tag.STR, Tag.INT, Tag.FLOAT, Tag.BOOL, Tag.NULL, Tag.MAP, Tag.SEQ)

fun nodeToJson(n: Node, path: String = "$"): JsonElement {
    if (n.anchor.isPresent) throw YamlError("$path: anchors/aliases are not allowed (&${n.anchor.get()})")
    if (n.tag !in standardTags) throw YamlError("$path: tag ${n.tag} is not allowed")
    return when (n) {
        is ScalarNode -> when (n.tag) {
            Tag.NULL -> JsonNull
            Tag.BOOL -> JsonPrimitive(n.value.lowercase() == "true")
            Tag.INT -> JsonUnquotedLiteral(n.value.toLong().toString())
            Tag.FLOAT -> JsonUnquotedLiteral(n.value)       // keep the source text; no Double round-trip
            else -> JsonPrimitive(n.value)
        }
        is SequenceNode -> JsonArray(n.value.mapIndexed { i, c -> nodeToJson(c, "$path[$i]") })
        is MappingNode -> {
            val m = LinkedHashMap<String, JsonElement>()
            for (t in n.value) {
                val k = t.keyNode
                if (k !is ScalarNode) throw YamlError("$path: non-scalar key")
                if (k.value in m) throw YamlError("$path: duplicate key '${k.value}'")
                m[k.value] = nodeToJson(t.valueNode, "$path.${k.value}")
            }
            JsonObject(m)
        }
        else -> throw YamlError("$path: unsupported node")
    }
}

/** Plain snakeyaml-engine Load with the same settings: to show what the library itself enforces. */
fun plainLoad(text: String): Any? = Load(loadSettings()).loadFromString(text)

// ---------------- Clikt: 3 commands ----------------
class Root : CliktCommand(name = "cbomatic") {
    init {
        versionOption("0.0.0-spike", names = setOf("--version"))
        // Full clikt (Mordant): coloured help, wrapped at 100 columns. E7_ANSI=truecolor forces colour
        // (to show it when stdout is not a console); otherwise Mordant detects the terminal.
        val forced = System.getenv("E7_ANSI")?.let { AnsiLevel.valueOf(it.uppercase()) }
        context { terminal = Terminal(width = 100, ansiLevel = forced) }
    }
    override fun run() = Unit
}

class Scan : CliktCommand(name = "scan") {
    override fun help(context: Context) = "Scan an APK, .apks set or AAB. Offline; nothing leaves this machine."
    val input by argument(help = "APK, .apks or AAB")
    val format by option("--format", help = "cdx,csv,appendix-t,report-md,all (default all)")
        .split(",").multiple()
    val subjectPackages by option("--subject-packages", help = "repeatable and/or comma-separated")
        .split(",").multiple()

    override fun run() {
        val known = setOf("cdx", "csv", "appendix-t", "report-md", "md", "all")
        val fmts = format.flatten().map { if (it == "md") "report-md" else it }.toSortedSet()
        fmts.firstOrNull { it !in known }?.let { throw UsageError("unknown token '$it'", "--format") }
        val subj = subjectPackages.flatten().toSortedSet()
        echo("scan input=$input format=${fmts.ifEmpty { setOf("all") }} subjectPackages=$subj")
    }
}

class Validate : CliktCommand(name = "validate") {
    override fun help(context: Context) = "Validate a rule pack (YAML)."
    val file by argument()
    override fun run() {
        val text = File(file).readText()
        val tree = try { yamlToJson(text) } catch (e: Exception) {
            echo("CBM-E011 ${e.javaClass.simpleName}: ${e.message?.lineSequence()?.first()}", err = true)
            throw ProgramResult(2)
        }
        val pack = try { strictJson.decodeFromJsonElement(RulePack.serializer(), tree) } catch (e: Exception) {
            echo("CBM-E011 ${e.javaClass.simpleName}: ${e.message?.lineSequence()?.first()}", err = true)
            throw ProgramResult(2)
        }
        val back = strictJson.encodeToString(RulePack.serializer(), pack)
        val again = strictJson.decodeFromString(RulePack.serializer(), back)
        echo("ok pack=${pack.pack.id} rules=${pack.rules.size} params=${pack.params} roundTripEqual=${again == pack}")
        echo("json=$back")
    }
}

class Version : CliktCommand(name = "version") {
    override fun run() {
        echo("cbomatic 0.0.0-spike kotlin=${KotlinVersion.CURRENT} java=${System.getProperty("java.version")} " +
            "os=${System.getProperty("os.name")} classVersion=${Version::class.java.classLoader
                .getResourceAsStream("e7/Version.class")!!.use { it.readNBytes(8)[7].toInt() }}")
    }
}

fun cli(args: Array<String>): Int {
    val cmd = Root().subcommands(Scan(), Validate(), Version(), YamlProbe())
    return try {
        cmd.parse(args); 0
    } catch (e: PrintHelpMessage) {
        println(cmd.getFormattedHelp(e)); 0
    } catch (e: PrintCompletionMessage) {
        println(e.message); 0
    } catch (e: PrintMessage) {
        println(e.message); e.statusCode
    } catch (e: ProgramResult) {
        e.statusCode
    } catch (e: UsageError) {
        System.err.println("CBM-E012 ${cmd.getFormattedHelp(e)?.trim()?.lines()?.last()}"); 2
    } catch (e: CliktError) {
        System.err.println("CBM-E012 ${e.message}"); 2
    } catch (e: Throwable) {
        System.err.println("CBM-E000 ${e.javaClass.name}"); 3
    }
}

// ---------------- Probes: what the YAML library enforces by itself ----------------
class YamlProbe : CliktCommand(name = "yaml-probe") {
    val file by argument()
    override fun run() {
        val text = File(file).readText()
        val plain = try { "loaded ${plainLoad(text)?.javaClass?.simpleName}" } catch (e: Exception) {
            "${e.javaClass.simpleName}: ${e.message?.lineSequence()?.first()}"
        }
        val ours = try { "ok ${yamlToJson(text).toString().take(80)}" } catch (e: Exception) {
            "${e.javaClass.simpleName}: ${e.message?.lineSequence()?.first()}"
        }
        echo("plain Load : $plain")
        echo("our loader : $ours")
    }
}

fun main(args: Array<String>) { exitProcess(cli(args)) }
