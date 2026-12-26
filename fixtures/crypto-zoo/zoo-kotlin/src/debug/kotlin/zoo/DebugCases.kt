package zoo

import zoo.dup.Kt053AesGcmDup

/** Debug-only cases: kt053, the copy of kt001 that the debug build places in a later DEX of the chain (A.11). */
object DebugCases {
    val EXTRA: List<Case> = listOf(Case { Kt053AesGcmDup.run(it) })
}
