# M0-09: Android facts F2–F6 and fixture build pins

Date: 2026-12-17. Spike code: `spikes/android-facts/` (app = F2–F4 logcat app; f5 = d8 inputs and dumps).

## Summary

| Fact | Answer | Evidence |
|---|---|---|
| F2 | **No.** On every tested release (API 24, 28, 34, 36, 37), `RSA/ECB/OAEPWithSHA-256AndMGF1Padding` with no `OAEPParameterSpec` uses **SHA-256** for MGF1 (same digest as OAEP), not SHA-1. The provider is Conscrypt (`AndroidOpenSSL`) on API 28+ and BC 1.54 on API 24; both give SHA-256. This differs from the Oracle/OpenJDK SunJCE default (SHA-1). | Logcat on all 5 levels: `params digest=SHA-256 mgf=MGF1 mgfDigest=SHA-256`; decrypting with an explicit MGF1=SHA-1 spec fails (`BadPaddingException`), MGF1=SHA-256 succeeds. |
| F3 | Bare `Cipher.getInstance("RSA")` resolves to provider **BC** and uses **NoPadding** (textbook RSA) on all 5 levels: encryption is deterministic, raw decryption returns the plaintext byte, PKCS#1 decryption fails. | Logcat on all 5 levels (`provider=BC`, `deterministic=true`, `rawDecryptValue=42`, `decrypt RSA/ECB/PKCS1Padding -> fail`). |
| F4 | Keystore sizes without `setKeySize`: **RSA 2048 (e = 65537), EC 256 (P-256), AES 128, HMAC = digest length** (SHA1 160, SHA224 224, SHA256 256, SHA384 384, SHA512 512). | Logcat on all 5 levels (`F4 …` lines). |
| F5 | D8 (r8 9.6.3) lowers `invokedynamic makeConcatWithConstants` to **`StringBuilder` at every min-api tested (21–37), in release and debug, and in R8 full mode.** No min-api switches it to `invoke-custom`. | `f5/javap-classes17.txt` (input has `invokedynamic … makeConcatWithConstants`); `f5/dexdump-api36.txt`; counts below. |
| F6 | **AGP 8.0.0** made R8 full mode the default (`android.enableR8.fullMode` default `true`, was `false`). | AGP 8.0.0 release notes, section "Breaking changes: build option default values", row `android.enableR8.fullMode`: "AGP 8.0 enables R8 full mode by default." https://developer.android.com/build/releases/past-releases/agp-8-0-0-release-notes |

## Coverage of API levels

| API | Image | F2 provider | Result | Log |
|---|---|---|---|---|
| 24 (Android 7.0) | `system-images;android-24;default;x86_64` r08, fingerprint `Android/sdk_phone_x86_64/generic_x86_64:7.0/NYC/4174735` | BC 1.54 | same answers | `android-facts/logcat-api24.txt` |
| 28 (Android 9) | `system-images;android-28;default;x86_64` r04, fingerprint `…:9/PSR1.180720.012/4923214` | AndroidOpenSSL 1.0 | same | `logcat-api28.txt` |
| 34 (Android 14) | `system-images;android-34;default;x86_64` r04, fingerprint `…:14/UE1A.230829.036.A1/11228894` | AndroidOpenSSL 1.0 | same | `logcat-api34.txt` |
| 36 (Android 16) | `android-36/google-tv/x86` (AVD `Television_1080p`), fingerprint `…:16/BT2A.251018.001.A1/14340881` | AndroidOpenSSL 1.0 | same | `logcat-api36.txt` |
| 37 (Android 17) | `android-37.0/google_apis_playstore_ps16k/x86_64` (AVD `Pixel_8`), fingerprint `…:17/CP21.260330.005/15181570` | AndroidOpenSSL 1.0 | same | `logcat-api37.txt` |

The API 24/28/34 images were installed with `sdkmanager` from cmdline-tools 24.0.0 (`commandlinetools-win-17093898_latest.zip`, SHA-1 `967ec3b3…a1ce` matched Google's repository2-3.xml) into throwaway AVDs `m009_api24/28/34` (started with `-no-snapshot`). F2–F4 answers are identical on every level; only the provider behind F2 changes (BC on Android 7, Conscrypt from Android 9).

## F2/F3/F4 raw log (API 36; API 37 identical)

```
ENV sdk=36 release=16
F2 provider=AndroidOpenSSL 1.0
F2 params digest=SHA-256 mgf=MGF1 mgfDigest=SHA-256
F2 decrypt oaepDigest=SHA-256 mgf1=SHA-1 -> fail:BadPaddingException
F2 decrypt oaepDigest=SHA-256 mgf1=SHA-256 -> ok:m009
F3 provider=BC algorithm=RSA
F3 deterministic=true ctLen=256
F3 rawDecryptValue=42 (0x42 = NoPadding; 0002... = PKCS1 v1.5)
F3 decrypt RSA/ECB/PKCS1Padding -> fail:BadPaddingException
F3 decrypt RSA/ECB/NoPadding -> ok len=256 last=42
F4 RSA bits=2048 e=65537
F4 EC fieldBits=256 orderBits=256
F4 AES bits=128 insideSecureHardware=false
F4 HmacSHA1 bits=160 … HmacSHA512 bits=512
```

Method: `FactsActivity` runs the checks in `onCreate` and logs to tag `M009`; installed with
`adb -s emulator-5560 install -r app-debug.apk`, started with `am start -W -n dev.droidcbom.facts/.FactsActivity`,
read with `adb -s emulator-5560 logcat -d -s M009:I`. Emulators were started headless with `-no-snapshot-save` and stopped afterwards.
Emulator Keystore is software-backed (`insideSecureHardware=false`); default sizes come from the framework's `KeyGenParameterSpec` handling, not the hardware.

## F5 detail

Input: `class Concat { static String f(String a, int b) { return "AES/" + a + "/" + b; } }`, javac 21 `--release 17` (uses `invokedynamic makeConcatWithConstants`).
d8 = `com.android.tools:r8:9.6.3` (jar SHA-256 `1b6a1ae2e088c7821256c71e1e5df7b0d0b1e4ed397bede779bfe116754895ac`), `--lib android-36/android.jar`.

| Mode | min-api | DEX | invoke-custom | StringBuilder lines |
|---|---|---|---|---|
| D8 release | 21, 24, 25, 26, 27, 28, 30, 33, 34, 35, 36 | 035–039 | 0 | 6 |
| D8 release | 37 | 039 | 0 | 6 |
| D8 debug | 36 | 039 | 0 | 7 |
| R8 (full mode, `-keep class Concat`) | 36 | 039 | 0 | 6 |

Excerpt (`f5/dexdump-api36.txt`):
```
new-instance v0, Ljava/lang/StringBuilder;
const-string v1, "AES/"
invoke-direct {v0, v1}, Ljava/lang/StringBuilder;.<init>:(Ljava/lang/String;)V
invoke-virtual {v0, v2}, Ljava/lang/StringBuilder;.append:(Ljava/lang/String;)Ljava/lang/StringBuilder;
const-string v2, "/"
invoke-virtual {v0, v2}, Ljava/lang/StringBuilder;.append:(Ljava/lang/String;)Ljava/lang/StringBuilder;
invoke-virtual {v0, v3}, Ljava/lang/StringBuilder;.append:(I)Ljava/lang/StringBuilder;
invoke-virtual {v0}, Ljava/lang/StringBuilder;.toString:()Ljava/lang/String;
```
Consequence: §5.1.2 item 1 (constant `StringBuilder` chains) covers D8/R8 output; `invoke-custom` concat handling is not needed for D8-built apps. Other compilers (e.g. old Jack, or hand-written smali) may still emit `invoke-custom`; that is a REDUCED-coverage case, not a v0.1 feature.

## Proposed DESIGN text (not applied; owner decides)

1. **§5.1.5, bare RSA** (replace "padding is provider-dependent … M0 F3"):
   "Bare `"RSA"` = `RSA/ECB/NoPadding` (textbook RSA) on Android: the BC provider answers it (measured on Android 7, 9, 14, 16 and 17) → WEAK-RSA-RAW finding, padding `raw`, property `cbomatic:androidDefault=true`."
2. **§5.1.5 and A.14 row `RSA/ECB/OAEPWith<D>AndMGF1Padding`**: MGF1 digest = `<D>`, recorded as `"<D> (Android default)"` with property `cbomatic:mgf1Default=true` (measured on Android 7, 9, 14, 16, 17). Remove the "[M0 F2]" marker; keep the `JCA default parameters` row for bare `OAEPPadding` as is (not measured here).
3. **§5.1.5 Keystore defaults** → a `keystoreDefaults` table in `defaults.yaml` (data, not code):
   ```yaml
   keystoreDefaults:        # M0-09 F4, Android 7/9/14/16/17 emulators; source=default
     RSA: 2048
     EC: 256              # secp256r1
     AES: 128
     HmacSHA1: 160
     HmacSHA224: 224
     HmacSHA256: 256
     HmacSHA384: 384
     HmacSHA512: 512
   ```
4. **§5.1.2 item 1**: add "D8/R8 lower string concatenation to `StringBuilder` at every min-api (M0-09 F5, r8 9.6.3); `invoke-custom` concat is out of scope in v0.1."
5. **§10 #1 / A.11**: "R8 full mode is the AGP default since 8.0 (M0-09 F6), so the zoo's R8 variant needs no `android.enableR8.fullMode` flag."

## Fixture build pins proposal (A.11, `fixtures/crypto-zoo/`)

| Pin | Value | Why |
|---|---|---|
| AGP | **9.5.3** | Latest stable on Google Maven (17 Dec 2026); same as the `aapt2-proto` version vendored in `:proto`, so resource protobufs match. R8 full mode is the default (F6). Already built offline here. |
| Gradle (zoo wrapper) | same as main repo (9.9.4) | AGP 9.5 accepts it (the M0-02 test app and this spike built with it). |
| compileSdk / targetSdk | **36** | Builds with AGP 9.5.3 in this spike. API 37 platforms are installed but not tried with AGP 9.5.3; revisit at M2. |
| minSdk | 24 | DESIGN §10 #1. |
| build-tools | **36.0.0** | Installed; matches compileSdk; its `dexdump` was used for F5. |
| JDK | **21** (Temurin) | Same toolchain as the main build; AGP 9 needs ≥ 17. |
| R8 | bundled with AGP 9.5.3 (no separate pin) | Full mode by default. |

These go into the `fixtures.lock` header (`# agp=9.5.3`, `# buildTools=36.0.0`, `# jdk=21`).

## Open points
1. None for F2–F6. The connected physical device (`k14`) was **not** used.
