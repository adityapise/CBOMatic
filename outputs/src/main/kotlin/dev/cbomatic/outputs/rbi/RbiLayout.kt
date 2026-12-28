package dev.cbomatic.outputs.rbi

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Where the RBI texts come from and when they were compared with the page. */
@Serializable
public data class RbiSource(val title: String, val url: String, val reportDate: String, val comparedOn: String)

/** One Annex III field: [name] is RBI's text, [key] is CBOMatic's handle for it. */
@Serializable
public data class RbiField(val key: String, val name: String)

@Serializable
public data class RbiDomain(val title: String, val fields: List<RbiField>)

@Serializable
public data class RbiAnnexIII(val title: String, val metadataTitle: String, val metadata: List<RbiField>, val domains: List<RbiDomain>)

@Serializable
public data class RbiQuestion(val number: Int, val area: String, val question: String)

@Serializable
public data class RbiArea(val letter: String, val name: String, val questions: List<RbiQuestion>)

@Serializable
public data class RbiAnnexV(val title: String, val questionnaireTitle: String, val columns: List<String>, val areas: List<RbiArea>)

/**
 * `cbomatic/layout/rbi-layout.json`: field names and questions of Annex III and V of the RBI Q-SAFE committee report,
 * word for word. They are never typed in code (§3.10).
 */
@Serializable
public data class RbiLayout(val comment: String = "", val source: RbiSource, val annexIII: RbiAnnexIII, val annexV: RbiAnnexV) {
    public companion object {
        private const val RESOURCE = "/cbomatic/layout/rbi-layout.json"

        /** The bundled layout. */
        public val DEFAULT: RbiLayout by lazy {
            val text = requireNotNull(RbiLayout::class.java.getResourceAsStream(RESOURCE)) { "missing $RESOURCE" }
                .use { it.readBytes().toString(Charsets.UTF_8) }
            Json.decodeFromString(serializer(), text)
        }
    }
}
