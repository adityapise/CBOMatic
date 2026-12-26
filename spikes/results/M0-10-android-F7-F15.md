# M0-10: Android facts F7, F8, F11, F13, F15

Date: 2026-12-18. Spike code: `spikes/android-facts/app` (new `TlsFactsActivity`, logcat tag `M010`; the
M0-09 `FactsActivity` is unchanged). Logs: `spikes/android-facts/m010-*.txt`.

## Summary

| Fact | Answer | Evidence |
|---|---|---|
| F7 | **Cleartext:** off by default for apps with **targetSdk ≥ 28**, and only on devices running **API ≥ 28** (a targetSdk-36 app still permits cleartext on an API 24 device). **User CAs:** not trusted by default for **targetSdk ≥ 24**. **TLS 1.3:** enabled by default on devices running **API ≥ 29** (any targetSdk). | Docs (quotes below); runtime `F7 cleartextPermitted=` on API 24/28/29/34/36/37 with targetSdk 36 and on API 34/37 with targetSdk 27; Conscrypt `NativeCrypto.DEFAULT_PROTOCOLS = TLSV13_PROTOCOLS` from `android-10.0.0_r1` |
| F8 | **Yes.** Android does not check APK signer certificate validity. An APK signed with a certificate valid 1–3 Jan 2000 installs and runs on API 24 (v1, v2) and API 37 (v1, v3). | `m010-expired-api24.txt`, `m010-expired-api37.txt`; AOSP `frameworks/base` `android-17.0.0_r2` (`008444ab4b0b846a884dcbe6de97d8d5cd4e7451`): no `checkValidity` call in `core/java/android/util/apk/ApkSignatureSchemeV2Verifier.java`, `ApkSignatureSchemeV3Verifier.java`, `ApkSigningBlockUtils.java`, `ApkSignatureVerifier.java` or `core/java/android/util/jar/StrictJarVerifier.java` (certificates only parsed with `CertificateFactory.generateCertificate`) |
| F11 | **Yes, still true (18 Dec 2026).** `dart:io` on Android loads trust roots only from `/apex/com.android.conscrypt/cacerts` (else `/system/etc/security/cacerts`) and never reads the NSC, so NSC pins, `<trust-anchors>` and user CAs do not apply to `dart:io`. Both issues are **open**. | dart-lang/sdk `main` `df44c984d881079a8282d16de56b5d1b8df2e5ee`, `runtime/bin/security_context_linux.cc` lines 80–99 (`SSLCertContext::TrustBuiltinRoots`, `#if defined(DART_HOST_OS_ANDROID)`), no NSC reference in the file; flutter/flutter#96722 open (P2, `team-android`, updated 2026-12-03); dart-lang/sdk#35981 open (`type-enhancement`, `library-io`) |
| F13 | **Minimum enabled TLS by device API level** (platform defaults, `HttpsURLConnection` / `SSLSocketFactory.getDefault()` / `SSLContext.getDefault()`): **TLS 1.0 on API 24–34**, **TLS 1.2 on API 36–37** (measured), API 35 = TLS 1.2 from source only. Maximum: 1.2 on API 24–28, 1.3 from API 29. On API 36–37 TLS 1.0/1.1 are not even supported, **whatever the targetSdk** (27 and 36 measured on API 37). **Caveat:** since Android 10 Conscrypt is a Mainline module (`com.android.conscrypt`), so on API 29–34 the lower bound depends on the installed module version, not only the API level (see "Mainline caveat"). | Table A; Conscrypt `NativeCrypto.java` and `platform/.../Platform.java` per tag (Table D) |
| F15 | **`SSLv3` and `SSL` enable SSLv3 on API 24–25.** On Android 7.x Conscrypt registers `SSL` and `SSLv3` → `OpenSSLContextImpl$SSLv3`, whose default protocols are `SSLv3,TLSv1,TLSv1.1,TLSv1.2`. From Android 8.0 `SSLv3` is not registered (`NoSuchAlgorithmException`, measured API 28–37) and `SSL` is an alias of the `TLS` context (same class, same protocols). `TLSv1` and `TLSv1.1` do **not** restrict to that version: they enable TLS 1.0–1.2 (no 1.3) on API 24–34 and **only TLS 1.2** on API 36–37. | Table B; Table C (registrations from `OpenSSLProvider.java` per tag + runtime `F15reg` lines) |

## Table A: device API level → platform default TLS range, cleartext, user CAs

"Cleartext" and "User CAs" are the defaults with **no NSC and no `android:usesCleartextTraffic`**. They depend on the app's targetSdk **and** on the device level.

| Device API | Min TLS enabled | Max TLS enabled | Cleartext default (targetSdk ≥ 28 app) | Cleartext default (targetSdk ≤ 27 app) | User CAs trusted (targetSdk ≥ 24 app) | Evidence |
|---|---|---|---|---|---|---|
| 24–25 (7.x) | TLS 1.0 | TLS 1.2 | **permitted** (device predates the 28 rule) | permitted | no | measured API 24 (`m010-logcat-api24.txt`: `socketEnabled=TLSv1,TLSv1.1,TLSv1.2`, `cleartextPermitted=true` with targetSdk 36); Conscrypt `android-7.0.0_r1`; SSLSocket doc table |
| 26–27 (8.x) | TLS 1.0 | TLS 1.2 | permitted | permitted | no | source only: Conscrypt `android-8.0.0_r1`, `android-8.1.0_r1` (`DEFAULT_PROTOCOLS = TLSV12_PROTOCOLS` = TLSv1, TLSv1.1, TLSv1.2); cleartext: docs ("Up to Android 8.1 (API level 27), cleartext support is enabled by default") |
| 28 (9) | TLS 1.0 | TLS 1.2 | **not permitted** | permitted | no | measured API 28 (`m010-logcat-api28.txt`); Conscrypt `android-9.0.0_r1` |
| 29–34 (10–14) | TLS 1.0 (stock module; see caveat) | TLS 1.3 | not permitted | permitted (measured API 34 and 37, targetSdk 27) | no | measured API 29, 34 and the physical device k14 (API 34, module `340090000`); Conscrypt `android-10.0.0_r1` … `android-14.0.0_r1` (`DEFAULT_PROTOCOLS = TLSV13_PROTOCOLS` = TLSv1, TLSv1.1, TLSv1.2, TLSv1.3) |
| 35 (15) | TLS 1.2 (source only) | TLS 1.3 | not permitted | permitted | no | **not measured.** Conscrypt `android-15.0.0_r1` `platform/src/main/java/org/conscrypt/Platform.java`: `isTlsV1Deprecated()` returns `true` and `isTlsV1Supported()` returns `false` → `NativeCrypto.getDefaultProtocols()` = TLSv1.2, TLSv1.3 |
| 36 (16) | TLS 1.2 | TLS 1.3 | not permitted | not measured (the TV image's installer hung on the targetSdk-27 APK) | no | measured API 36 (`m010-logcat-api36.txt`: `socketEnabled=TLSv1.2,TLSv1.3`, `supported=TLSv1.2,TLSv1.3`); Conscrypt `android-16.0.0_r1` |
| 37 (17) | TLS 1.2 | TLS 1.3 | not permitted | permitted | no | measured API 37 with targetSdk 36 and 27 (`m010-logcat-api37.txt`, `m010-logcat-api37-t27.txt`); Conscrypt `android-17.0.0_r2` |

User CAs on targetSdk ≤ 23: trusted (docs). Not relevant for minSdk ≥ 24 apps targeting ≥ 24. User-CA trust was not measured at runtime: that needs a user CA installed on the emulator, which is out of the time budget. It is documented only.

**Mainline caveat (F13).** Conscrypt is updated through Google Play system updates on API 29+, so the module version can be newer than the platform image. In the `android-15.0.0_r1` and later module sources, TLS 1.0/1.1 are off by default (`Platform.isTlsV1Deprecated()`). So an API 29–34 device with a newer module may already start at TLS 1.2. Measured: the stock API 29 and API 34 emulator images and the physical API 34 device k14 (module `com.android.conscrypt` versionCode `340090000`, security patch 2025-06-05) all still enable TLS 1.0. No device with a 35+ module on API 29–34 was available. For the tool this means: on API 29–34, TLS 1.0 is the **lowest** minimum a device can have (a lower bound), not a guarantee.

## Table B (F15): `SSLContext.getInstance(name)` → enabled protocols per device API

Protocols as enabled on a socket from `getSocketFactory().createSocket()` after `init(null, null, null)`. `getDefaultSSLParameters()` and `createSSLEngine().getEnabledProtocols()` gave the same lists on every level. NSAE = `NoSuchAlgorithmException`.

| Name | API 24 | API 28 | API 29 | API 34 (emu + k14) | API 36 | API 37 |
|---|---|---|---|---|---|---|
| `SSL` | **SSLv3**, 1.0, 1.1, 1.2 | 1.0, 1.1, 1.2 | 1.0, 1.1, 1.2, 1.3 | 1.0, 1.1, 1.2, 1.3 | 1.2, 1.3 | 1.2, 1.3 |
| `SSLv3` | **SSLv3**, 1.0, 1.1, 1.2 | NSAE | NSAE | NSAE | NSAE | NSAE |
| `TLS` | 1.0, 1.1, 1.2 | 1.0, 1.1, 1.2 | 1.0, 1.1, 1.2, 1.3 | 1.0, 1.1, 1.2, 1.3 | 1.2, 1.3 | 1.2, 1.3 |
| `TLSv1` | 1.0, 1.1, 1.2 | 1.0, 1.1, 1.2 | 1.0, 1.1, 1.2 | 1.0, 1.1, 1.2 | 1.2 | 1.2 |
| `TLSv1.1` | 1.0, 1.1, 1.2 | 1.0, 1.1, 1.2 | 1.0, 1.1, 1.2 | 1.0, 1.1, 1.2 | 1.2 | 1.2 |
| `TLSv1.2` | 1.0, 1.1, 1.2 | 1.0, 1.1, 1.2 | 1.0, 1.1, 1.2 | 1.0, 1.1, 1.2 | 1.2 | 1.2 |
| `TLSv1.3` | NSAE | NSAE | 1.0, 1.1, 1.2, 1.3 | 1.0, 1.1, 1.2, 1.3 | 1.2, 1.3 | 1.2, 1.3 |
| `Default` | 1.0, 1.1, 1.2 | 1.0, 1.1, 1.2 | 1.0, 1.1, 1.2, 1.3 | 1.0, 1.1, 1.2, 1.3 | 1.2, 1.3 | 1.2, 1.3 |

Supported protocols (`getSupportedSSLParameters`): API 24 = SSLv3, 1.0, 1.1, 1.2; API 28 = 1.0, 1.1, 1.2; API 29/34 = 1.0–1.3; API 36/37 = 1.2, 1.3 only. The API 37 targetSdk-27 run gave the same lists as targetSdk 36 (`TLSv1` → `TLSv1.2` only).

Not measured: whether `setEnabledProtocols(new String[]{"TLSv1"})` throws or is silently filtered on API 36+. In the source, `NativeCrypto.checkEnabledProtocols` throws `IllegalArgumentException("protocol … is not supported")`, and `Platform.isTlsV1Filtered()` (targetSdk ≤ 35) suggests silent filtering for older targets. Runtime check: not done.

## Table C (F15): Conscrypt `OpenSSLProvider` SSLContext registrations

All runtime `F15reg` lines show provider `AndroidOpenSSL 1.0`, class `com.android.org.conscrypt.OpenSSLProvider`, and no `Alg.Alias.SSLContext.*` entries. Registrations are plain `put("SSLContext.<name>", class)`.

| Source tag (external/conscrypt commit) | `SSL` | `SSLv3` | `TLS` | `TLSv1` | `TLSv1.1` | `TLSv1.2` | `TLSv1.3` | `Default` |
|---|---|---|---|---|---|---|---|---|
| `android-7.0.0_r1` (`de4ef934`), `android-7.1.1_r1` (`2486fc8f`) | `$SSLv3` | `$SSLv3` | `$TLSv12` | `$TLSv1` | `$TLSv11` | `$TLSv12` | — | `DefaultSSLContextImpl` |
| `android-8.0.0_r1` (`23f18c99`), `8.1.0_r1` (`db517b15`), `9.0.0_r1` (`fc409e28`) | `$TLSv12` | — | `$TLSv12` | `$TLSv1` | `$TLSv11` | `$TLSv12` | — | `DefaultSSLContextImpl` |
| `android-10.0.0_r1` (`4bfb4bfe`) | `$TLSv13` | — | `$TLSv13` | `$TLSv1` | `$TLSv11` | `$TLSv12` | `$TLSv13` | `DefaultSSLContextImpl` |
| `android-11.0.0_r1` (`bdcb39fa`) … `android-17.0.0_r2` (`5cf7a620`) | default suffix (`$TLSv13` on Android) | — | same as `SSL` | `$TLSv1` | `$TLSv11` | `$TLSv12` | `$TLSv13` | `DefaultSSLContextImpl$TLSv13` |

Runtime agrees on every measured level (API 24: 7.x row; 28: 8/9 row; 29: 10 row; 34/36/37: 11+ row).

## Table D: default-protocol source per tag (`NativeCrypto.java`)

| Tag | `DEFAULT_PROTOCOLS` | TLS 1.0/1.1 switch |
|---|---|---|
| `android-7.0.0_r1` … `android-9.0.0_r1` | `TLSV12_PROTOCOLS` = TLSv1, TLSv1.1, TLSv1.2 | — (SSLv3 supported only on 7.x) |
| `android-10.0.0_r1` … `android-14.0.0_r1` (`7695851d`) | `TLSV13_PROTOCOLS` = TLSv1, TLSv1.1, TLSv1.2, TLSv1.3 | — |
| `android-15.0.0_r1` (`f8e2d814`) | TLSv1/1.1 included only if `!Platform.isTlsV1Deprecated()`; Android `Platform.isTlsV1Deprecated()` = `true`, `isTlsV1Supported()` = `false` | hard-coded |
| `android-16.0.0_r1` (`156a72a6`), `android-17.0.0_r2` (`5cf7a620`) | set by `setTlsV1DeprecationStatus(deprecated, supported)`; Android `Platform` statics `DEPRECATED_TLS_V1 = true`, `ENABLED_TLS_V1 = false`, changeable by `Platform.setup(...)` | runtime (measured: off) |

The caller of `Platform.setup(...)` on Android was not found in `frameworks/base` (`ZygoteInit`, `ActivityThread`, `NetworkSecurityConfigProvider` checked). The measured state on API 36/37 is "deprecated, not supported".

## Documentation quotes (developer.android.com, read 18 Dec 2026)

- `privacy-and-security/security-config`, "Cleartext traffic": "Up to Android 8.1 (API level 27), cleartext support is enabled by default." / "Starting with Android 9 (API level 28), cleartext support is disabled by default."
- `guide/topics/manifest/application-element`, `android:usesCleartextTraffic`: "The default value for apps that target API level 27 or lower is "true". Apps that target API level 28 or higher default to "false"." / "This flag is ignored on Android 7.0 (API level 24) and above if an Android Network Security Config is present." / "This attribute is getting deprecated and will be ignored for apps targeting API levels 38 and above."
- `privacy-and-security/security-config`, "Customize trusted CAs": "… apps targeting Android 6.0 (API level 23) and lower also trust the user-added CA store by default." Base-config defaults listed there: targetSdk 28+ `cleartextTrafficPermitted="false"` + `system`; 24–27 `"true"` + `system`; ≤ 23 `"true"` + `system` + `user`.
- `about/versions/nougat/android-7.0`, "Default Trusted Certificate Authority": "By default, apps that target Android 7.0 only trust system-provided certificates and no longer trust user-added Certificate Authorities (CA)."
- `about/versions/10/behavior-changes-all`, "TLS 1.3 enabled by default": "In Android 10 and higher, TLS 1.3 is enabled by default for all TLS connections." / "If desired, you can obtain an SSLContext that has TLS 1.3 disabled by calling SSLContext.getInstance("TLSv1.2")."
- `reference/javax/net/ssl/SSLSocket`, client protocols table: SSLv3 supported 1–25, enabled 1–22; TLSv1 1+ / 1+; TLSv1.1 16+ / 20+; TLSv1.2 16+ / 20+; TLSv1.3 29+ / 29+. **The page does not show TLS 1.0/1.1 being disabled on API 35+** (it says "TLSv1 … enabled 1+"). The measured state and the Conscrypt source differ from the reference table.
- `reference/javax/net/ssl/SSLContext`: Default 10+, SSL 10+, SSLv3 10–25, TLS 1+, TLSv1 10+, TLSv1.1 16+, TLSv1.2 16+, TLSv1.3 29+.

## Coverage

| Run | Image / device | App targetSdk | Log |
|---|---|---|---|
| API 24 | `m009_api24`, `…:7.0/NYC/4174735` | 36 | `m010-logcat-api24.txt` |
| API 28 | `m009_api28`, `…:9/PSR1.180720.012/4923214` | 36 | `m010-logcat-api28.txt` |
| API 29 | new throwaway AVD `m010_api29` (`system-images;android-29;default;x86_64` r08), `…:10/QSR1.210820.001/7663313` | 36 | `m010-logcat-api29.txt` |
| API 34 | `m009_api34`, `…:14/UE1A.230829.036.A1/11228894` | 36, 27 | `m010-logcat-api34.txt`, `m010-logcat-api34-t27.txt` |
| API 34 | physical device k14, Conscrypt module 340090000 (fingerprint redacted) | 36 | `m010-logcat-k14-api34.txt` |
| API 36 | `Television_1080p`, `…:16/BT2A.251018.001.A1/14340881` | 36 | `m010-logcat-api36.txt` |
| API 37 | `Pixel_8`, `…:17/CP21.260330.005/15181570` | 36, 27 | `m010-logcat-api37.txt` (the activity ran twice; both runs are identical), `m010-logcat-api37-t27.txt` |
| F8 | API 24 and API 37 emulators; APKs signed with an RSA-2048 cert valid 2000-01-01 to 2000-01-03 (`apksigner` 36.0.0): v2+v3 (targetSdk 36) and v1-only (targetSdk 27) | — | `m010-expired-api24.txt`, `m010-expired-api37.txt` |

Method: `TlsFactsActivity` logs to tag `M010`. It was installed with `adb install -r`, started with `am start -n dev.droidcbom.facts/.TlsFactsActivity`, and read with `adb logcat -d -s M010:I`. Emulators ran headless with `-no-snapshot-save` and were stopped afterwards. The targetSdk-27 variant is built with `-Pm010TargetSdk=27`. On k14 the app was installed, run once and uninstalled.

## Proposed values (not applied; owner decides)

1. **A.19 NSC defaults** (replace the table, and the `platformRange` sentence "minimum enabled: lower bound unknown"):

   | `targetSdk` | Cleartext default (no `usesCleartextTraffic`) | User CAs trusted in release |
   |---|---|---|
   | < 24 | permitted | yes |
   | 24–27 | permitted | no |
   | ≥ 28 | not permitted **on API 28+ devices; permitted on API 24–27 devices** | no |

   New rule: with targetSdk ≥ 28 and minSdk ≤ 27, the "cleartext not permitted" default holds only on API 28+. The report says "cleartext permitted by default on API <minSdk>–27 devices". Severity is left to §7.3: this is an owner decision whether it raises a finding or stays INFO.

   `platformRange` text: `Android API <minSdk>–<targetSdk>: TLS 1.0–1.2 on API 24–28, 1.0–1.3 on API 29–34, 1.2–1.3 on API 35+; on API 29–34 the minimum can be 1.2 with an updated Conscrypt module`. Rendered only for the API range the app covers.

2. **`defaults.yaml` `nscDefaults`** (today `{}`):
   ```yaml
   nscDefaults:            # M0-10 F7/F13; source: spikes/results/M0-10-android-F7-F15.md
     cleartextDefaultOffFromTargetSdk: 28
     cleartextDefaultOffFromDeviceApi: 28
     userCaDefaultOffFromTargetSdk: 24
     platformTls:          # device API ranges; min/max enabled by default
       - { fromApi: 24, toApi: 28, min: TLSv1, max: TLSv1.2, measured: true }
       - { fromApi: 29, toApi: 34, min: TLSv1, max: TLSv1.3, measured: true, conscryptUpdatable: true }
       - { fromApi: 35, toApi: 35, min: TLSv1.2, max: TLSv1.3, measured: false }
       - { fromApi: 36, toApi: null, min: TLSv1.2, max: TLSv1.3, measured: true }
   ```

3. **A.16: new data file `tls-context-names.yaml`** (`analyzers/.../knowledge/`; P12 already says "the name list lives in the A.16 data file"):
   ```yaml
   # SSLContext.getInstance(name) on Android (Conscrypt). M0-10 F15.
   - { name: "SSLv3",   enables: "SSLv3–TLSv1.2", devices: "API 24–25", absentFrom: 26, source: "external/conscrypt android-7.0.0_r1 OpenSSLProvider.java; M0-10 Table B", licence: own }
   - { name: "SSL",     enables: "SSLv3–TLSv1.2 on API 24–25; same as TLS from API 26", source: "…", licence: own }
   - { name: "TLSv1",   enables: "TLSv1–TLSv1.2 (no 1.3) on API 24–34; TLSv1.2 only on API 35+", source: "…", licence: own }
   - { name: "TLSv1.1", enables: "as TLSv1", source: "…", licence: own }
   - { name: "TLSv1.2", enables: "TLSv1–TLSv1.2 on API 24–34; TLSv1.2 on API 35+", source: "…", licence: own }
   - { name: "TLS",     enables: "platform default", source: "…", licence: own }
   - { name: "TLSv1.3", enables: "platform default; NoSuchAlgorithmException below API 29", source: "…", licence: own }
   - { name: "Default", enables: "platform default", source: "…", licence: own }
   ```

4. **§5.3 and A.16 "Versioned `SSLContext` names" (ASK OWNER).** Two premises are wrong:
   - "Conscrypt registers `"SSL"` as an alias of the default TLS context" is true **only from API 26**. On API 24–25, `getInstance("SSL")` (like `"SSLv3"`) enables **SSLv3**. Proposal: `SSL` and `SSLv3` set `minExplicitVersion = SSLv3` **when minSdk ≤ 25**, with the finding text "applies on API 24–25 devices". With minSdk ≥ 26, `SSL` is not flagged, and `SSLv3` throws at runtime (INFO at most, no WEAK-TLS-LT12).
   - `TLSv1` / `TLSv1.1` do not turn TLS 1.0/1.1 on beyond the platform default. They enable the same 1.0–1.2 range as the default on API 24–28, remove TLS 1.3 on API 29–34, and give TLS 1.2 only on API 35+. Flagging them as WEAK-TLS-LT12, while "WEAK-TLS-LT12 never fires on a platform default", is inconsistent for the API 24–34 range. Options: (a) keep the flag (the developer *asked* for an old version; evidence says "enables TLS 1.0–1.2, no TLS 1.3, on API 24–34; TLS 1.2 only on API 35+"); (b) flag only when minSdk ≤ 34, at the same severity as (a); (c) downgrade to INFO "pins TLS ≤ 1.2". My suggestion is (b), but this is the owner's call.
   - `setEnabledProtocols` / `SSLParameters.setProtocols` with versions below 1.2 stay as they are. They do enable TLS 1.0/1.1 explicitly on API 24–34, and on API 35+ they throw or are filtered (not measured).

5. **§5.4:** "Android does not enforce signer cert validity, M0 F8" is confirmed. Remove the "[M0 F8]" open marker. `SIGN-CERT-EXPIRED` stays INFO.

6. **§5.3 Stack scope (F11):** the current text is correct. Possible addition: "`dart:io` trusts only the system root store (Conscrypt APEX `cacerts`, else `/system/etc/security/cacerts`); user CAs and NSC `<trust-anchors>` do not apply (Dart SDK `security_context_linux.cc`)". Whether `dart:io` honours `cleartextTrafficPermitted`: **unknown** (not checked).

7. **Appendix G:** F7, F8, F11, F13, F15 answered on 18 Dec 2026 (M0-10). F13 keeps a residual: an API 29–34 device with a Conscrypt module ≥ 35 was not measured.

## Open points

1. API 35 was not measured: there is no image, so the row comes from source only.
2. On API 36 the targetSdk-27 run did not complete: `adb install` hung on the Google TV image. API 37 covers the same question.
3. Not measured: whether user CAs are trusted, the `setEnabledProtocols("TLSv1")` behaviour on API 35+, and whether `dart:io` respects the NSC cleartext flag.
4. The developer.android.com SSLSocket table still lists TLSv1 as "enabled 1+". That is wrong for API 36–37 as measured. Cite the measurement, not the table, for those levels.
