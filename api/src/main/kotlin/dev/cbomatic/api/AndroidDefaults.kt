@file:UseSerializers(SortedMapSerializer::class)

package dev.cbomatic.api

import java.util.SortedMap
import kotlinx.serialization.Serializable
import kotlinx.serialization.UseSerializers

/** What a bare cipher name means on Android (§5.1.5; M0-09 F3): the filled-in mode and padding and the flag to set. */
@ExperimentalCbomaticApi
@Serializable
public data class CipherDefault(val mode: String, val padding: String, val flag: AlgFlag)

/**
 * Platform defaults measured in M0-09 on Android 7, 9, 14, 16 and 17 (`defaults.yaml` `androidDefaults:`).
 * Keys of [cipher] and [keystoreKeySize] are upper-case algorithm names.
 */
@ExperimentalCbomaticApi
@Serializable
public data class AndroidDefaults(
    val cipher: SortedMap<String, CipherDefault>,
    /** F2: `OAEPWith<D>AndMGF1Padding` without a spec uses `<D>` for MGF1 too. */
    val oaepMgf1SameAsOaep: Boolean,
    /** F4: Android Keystore key size when `setKeySize` is not called. */
    val keystoreKeySize: SortedMap<String, Int>,
)

/** One device-API range of platform TLS defaults (A.19; M0-10 F13). [toApi] null = open-ended. */
@ExperimentalCbomaticApi
@Serializable
public data class PlatformTlsRange(
    val fromApi: Int,
    val toApi: Int?,
    /** `TLSv1`, `TLSv1.2`: lowest version enabled by default. */
    val min: String,
    val max: String,
    val measured: Boolean,
    /** API 29–34: Conscrypt is a Mainline module, so [min] is only a lower bound. */
    val conscryptUpdatable: Boolean = false,
)

/** NSC defaults when no NSC is referenced (`defaults.yaml` `nscDefaults:`; A.19, M0-10 F7/F13). */
@ExperimentalCbomaticApi
@Serializable
public data class NscDefaults(
    val cleartextDefaultOffFromTargetSdk: Int,
    val cleartextDefaultOffFromDeviceApi: Int,
    val userCaDefaultOffFromTargetSdk: Int,
    /** `android:usesCleartextTraffic` is ignored for apps targeting this API level and above (developer.android.com). */
    val usesCleartextIgnoredFromTargetSdk: Int,
    /** Sorted by [PlatformTlsRange.fromApi], contiguous. */
    val platformTls: List<PlatformTlsRange>,
)
