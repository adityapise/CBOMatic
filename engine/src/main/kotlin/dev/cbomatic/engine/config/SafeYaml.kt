package dev.cbomatic.engine.config

import org.snakeyaml.engine.v2.api.LoadSettings
import org.snakeyaml.engine.v2.composer.Composer
import org.snakeyaml.engine.v2.events.CollectionEndEvent
import org.snakeyaml.engine.v2.events.CollectionStartEvent
import org.snakeyaml.engine.v2.events.Event
import org.snakeyaml.engine.v2.exceptions.MarkedYamlEngineException
import org.snakeyaml.engine.v2.exceptions.YamlEngineException
import org.snakeyaml.engine.v2.nodes.MappingNode
import org.snakeyaml.engine.v2.nodes.Node
import org.snakeyaml.engine.v2.nodes.ScalarNode
import org.snakeyaml.engine.v2.nodes.SequenceNode
import org.snakeyaml.engine.v2.nodes.Tag
import org.snakeyaml.engine.v2.parser.Parser
import org.snakeyaml.engine.v2.parser.ParserImpl
import org.snakeyaml.engine.v2.scanner.StreamReader

/** A YAML value after [SafeYaml] checks: only maps, lists and scalars with their source text. */
public sealed interface YamlValue {
    /** 1-based source line where the value starts (0 when unknown); for messages only, not part of equality. */
    public val line: Int

    /** A scalar; [tag] is one of str, int, float, bool, null. */
    public data class Scalar(val text: String, val tag: String) : YamlValue {
        override var line: Int = 0
            internal set
    }

    public data class Seq(val items: List<YamlValue>) : YamlValue {
        override var line: Int = 0
            internal set
    }

    /** Keys keep their file order. */
    public data class Map(val entries: LinkedHashMap<String, YamlValue>) : YamlValue {
        override var line: Int = 0
            internal set

        /** 1-based source line of each key (supplement messages, `CBM-E009`). */
        public val keyLines: LinkedHashMap<String, Int> = LinkedHashMap()
    }
}

/**
 * A YAML file that breaks a [SafeYaml] rule; [path] is a `$.a.b[0]` location inside the document and [line] the
 * 1-based source line when known.
 */
public class YamlRuleException(public val path: String, message: String, public val line: Int? = null) : RuntimeException("$path: $message")

/**
 * The one YAML loader (§11.3, A.4, M0-03): size checked **before** parsing, node tree only (no object
 * construction), lists and maps nested at most [MAX_DEPTH] deep, no anchors or aliases at all, core tags only, no
 * duplicate keys.
 */
public object SafeYaml {
    /** 5 MiB, checked on the bytes: the parser's own code-point limit does not count comments (M0-03). */
    public const val MAX_BYTES: Int = 5 * 1024 * 1024

    /** Recursion depth limit for untrusted input: the composer and [convert] call themselves per level. */
    public const val MAX_DEPTH: Int = 64

    private val coreTags = mapOf(
        Tag.STR to "str", Tag.INT to "int", Tag.FLOAT to "float", Tag.BOOL to "bool", Tag.NULL to "null", Tag.MAP to "map", Tag.SEQ to "seq",
    )

    public fun load(bytes: ByteArray, label: String): YamlValue {
        if (bytes.size > MAX_BYTES) throw YamlRuleException("$", "file is larger than 5 MiB")
        val settings = LoadSettings.builder()
            .setMaxAliasesForCollections(0)
            .setCodePointLimit(MAX_BYTES)
            .setAllowDuplicateKeys(false)
            .setAllowRecursiveKeys(false)
            .setLabel(label)
            .build()
        val node = try {
            val parser = ParserImpl(settings, StreamReader(settings, String(bytes, Charsets.UTF_8)))
            Composer(settings, DepthLimited(parser)).singleNode
        } catch (e: YamlEngineException) {
            // With setMaxAliasesForCollections(0) the parser itself stops at an alias to a list or map.
            val alias = e.message.orEmpty().contains("aliases", ignoreCase = true)
            val line = (e as? MarkedYamlEngineException)?.problemMark?.orElse(null)?.let { it.line + 1 }
            throw YamlRuleException("$", if (alias) "anchors and aliases are not allowed" else "not valid YAML", line)
        } catch (_: IllegalArgumentException) {
            // The scanner parses the digits of a \x, \u or \U escape unchecked: a cut-off one is a NumberFormatException.
            throw YamlRuleException("$", "not valid YAML")
        }
        return if (node.isPresent) convert(node.get(), "$") else YamlValue.Map(LinkedHashMap())
    }

    /** Stops at the start of a list or map deeper than [MAX_DEPTH], before the composer goes into it. */
    private class DepthLimited(private val parser: Parser) : Parser by parser {
        private var depth = 0

        override fun next(): Event {
            val e = parser.next()
            when (e) {
                is CollectionStartEvent -> if (++depth > MAX_DEPTH) {
                    throw YamlRuleException("$", "nested deeper than $MAX_DEPTH levels", e.startMark.map { it.line + 1 }.orElse(null))
                }
                is CollectionEndEvent -> depth--
                else -> Unit
            }
            return e
        }
    }

    private fun lineOf(n: Node): Int = n.startMark.map { it.line + 1 }.orElse(0)

    private fun convert(n: Node, path: String): YamlValue {
        val line = lineOf(n)
        if (n.anchor.isPresent) throw YamlRuleException(path, "anchors and aliases are not allowed", line)
        val tag = coreTags[n.tag] ?: throw YamlRuleException(path, "tag ${n.tag} is not allowed", line)
        return when (n) {
            is ScalarNode -> YamlValue.Scalar(n.value, tag).also { it.line = line }
            is SequenceNode -> YamlValue.Seq(n.value.mapIndexed { i, c -> convert(c, "$path[$i]") }).also { it.line = line }
            is MappingNode -> {
                val m = LinkedHashMap<String, YamlValue>()
                val keyLines = LinkedHashMap<String, Int>()
                for (t in n.value) {
                    val k = t.keyNode as? ScalarNode ?: throw YamlRuleException(path, "keys must be plain text", lineOf(t.keyNode))
                    if (k.anchor.isPresent) throw YamlRuleException(path, "anchors and aliases are not allowed", lineOf(k))
                    if (k.value in m) throw YamlRuleException(path, "duplicate key '${k.value}'", lineOf(k))
                    m[k.value] = convert(t.valueNode, "$path.${k.value}")
                    keyLines[k.value] = lineOf(k)
                }
                YamlValue.Map(m).also {
                    it.line = line
                    it.keyLines.putAll(keyLines)
                }
            }
            else -> throw YamlRuleException(path, "unsupported node", line)
        }
    }
}
