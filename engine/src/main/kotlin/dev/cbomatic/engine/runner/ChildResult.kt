package dev.cbomatic.engine.runner

import kotlinx.serialization.Serializable

/** `<tmp>/child-result.json`, written by the child on the normal path (A.5). */
@Serializable
public data class ChildResult(
    val exitCode: Int,
    val exitReasons: List<String>,
    val scanComplete: Boolean,
    /** The stdout result line up to the coverage (A.10); the CLI adds the exit and the path. */
    val resultLine: String? = null,
    /** Warning lines of the run (`CBM-W…`, sorted), for stderr. */
    val warnings: List<String> = emptyList(),
    /** App id and version name from the manifest, for the `--bundle` zip name; null when unknown. */
    val appId: String? = null,
    val versionName: String? = null,
    /** Version code from the manifest, for the default output folder name (§8.1); null when unknown. */
    val versionCode: Long? = null,
    /** A parent-side error code the child hit (only `CBM-E010`, output not writable); null otherwise. */
    val errorCode: String? = null,
    /** The relative output path [errorCode] is about. */
    val errorPath: String? = null,
    /** The input is an AAR or JAR: the CLI words the exit line for a library. */
    val library: Boolean = false,
)

/** Fixed names inside the scan temp folder. */
public object TempLayout {
    public const val JOB: String = "job.json"
    public const val ARGS: String = "child.args"
    public const val CHILD_RESULT: String = "child-result.json"
    public const val HS_ERR: String = "hs_err.log"
    public const val JTMP: String = "jtmp"
    public const val NESTED: String = "nested"
}
