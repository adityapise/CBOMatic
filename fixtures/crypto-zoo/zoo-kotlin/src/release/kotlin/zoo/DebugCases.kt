package zoo

/** Release builds have no debug-only cases (kt053 is asserted on zoo-kotlin-debug.apk only). */
object DebugCases {
    val EXTRA: List<Case> = emptyList()
}
