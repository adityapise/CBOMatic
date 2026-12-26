package dev.cbomatic.api

/**
 * An APK Signing Block entry CBOMatic does not know (§5.4), shown as INFO in the report and `findings.csv`: the file
 * it is in ([location]) and its block ID in hex with the size in bytes ([detail]).
 */
public data class UnknownSigningBlock(val location: String, val detail: String)

/** Fixed codes and sentences about app signing (§5.4) that the analyzer and the writers share. */
public object SigningNotes {
    /** [InputFact] code of an unknown signing block; also shown in the "Rule ID" cell of `findings.csv`. */
    public const val UNKNOWN_BLOCK: String = "UNKNOWN_SIGNING_BLOCK"

    /** What to do about an [UnknownSigningBlock]. */
    public const val UNKNOWN_BLOCK_TODO: String =
        "Check which build or signing tool adds this block; CBOMatic does not know its ID."

    /** §5.4, for AAB input: stated next to the app-signing certificate status. */
    public const val AAB_PQ: String = "PQ signing is a Play App Signing setting, not visible in the bundle."
}
