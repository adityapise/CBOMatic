package dev.cbomatic.api

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Where a finding sits, for the attributor (§5.8). The type says what the text is; it is never guessed from the text
 * (a script path may end in `.so`, a package may be named like a file). No hint (`null`) means the app.
 */
@Serializable
public sealed interface OwnerHint {
    /** A class or package of compiled code, dotted (`com.bank.Crypto`). */
    @Serializable
    @SerialName("code")
    public data class CodePackage(val name: String) : OwnerHint

    /** A native library file, by its container-relative path (`lib/arm64-v8a/libssl.so`). */
    @Serializable
    @SerialName("native")
    public data class NativeFile(val path: String) : OwnerHint

    /** A JavaScript or Hermes bundle, by its path. It is script, never a native library. */
    @Serializable
    @SerialName("script")
    public data class ScriptBundle(val path: String) : OwnerHint

    /** A configuration source (`manifest`, `signing`); it belongs to the app. */
    @Serializable
    @SerialName("config")
    public data class Config(val name: String) : OwnerHint
}
