package dev.cbomatic.analyzers.coverage

/**
 * A glob on container-relative entry paths (`frameworks.yaml`, `protectors.yaml` `assetPatterns`): `*` and `?` stay
 * inside one folder, a whole `**` folder spans zero or more folders. Case-sensitive, as zip entry names are.
 */
public class PathGlob(public val pattern: String) {
    private val regex: Regex = Regex(
        buildString {
            append('^')
            val parts = pattern.split('/')
            parts.forEachIndexed { i, part ->
                val last = i == parts.lastIndex
                if (part == "**") {
                    append(if (last) ".*" else "(?:[^/]+/)*")
                } else {
                    part.forEach { c ->
                        when (c) {
                            '*' -> append("[^/]*")
                            '?' -> append("[^/]")
                            else -> append(Regex.escape(c.toString()))
                        }
                    }
                    if (!last) append('/')
                }
            }
            append('$')
        },
    )

    public fun matches(path: String): Boolean = regex.matches(path)
}
