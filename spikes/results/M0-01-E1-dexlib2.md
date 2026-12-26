# M0-01: Does smali-dexlib2 3.0.10 parse R8 full-mode output and DEX 039, 040 and 041 (incl. the 041 container)?
Date: 2026-12-16   Agent session: M0-01   Appendix G items: E1

## Answer (one paragraph, yes/no first)

**Yes, with one rule for 041.**
- **039:** dexlib2 3.0.10 parsed every file: about 1.33 million instructions per DEX set, 0 method errors.
- **040:** a synthetic file parsed with 0 errors. d8/R8 9.6.3 never writes the 040 header, so no tool-made 040 file exists to test.
- **041 container:** all 5 logical DEX sections parsed. The class and method totals equal the same code built as five 039 files.
  - **The rule:** the plain `DexFileFactory.loadDexFile(file)` call returns **only section 0**, silently: 6,989 of 34,301 classes. The zip path (`ZipDexContainer`) splits the container correctly, but CBOMatic uses its own zip reader. So the DEX pass must walk the sections itself, through the protected constructor `DexBackedDexFile(opcodes, buf, 0, verify, headerOffset)`. It is one 3-line subclass.
- **R8 full mode:** a 7.9 MB R8 9.6.3 full-mode output parsed with 0 errors. It had `-repackageclasses`, `-allowaccessmodification` and `-overloadaggressively`, and 1.18 million instructions.
- **Real release APK:** Aegis 3.4.3 from F-Droid parsed with 0 errors: 2 DEX files, 4,405 classes, 571,438 instructions. The R8 marker in the APK confirms full mode (`"r8-mode":"full"`, R8 8.10.21, AGP 8.10.0).

## Method (commands run, inputs used with SHA-256, versions)

- Versions:
  - Gradle 9.9.4 (wrapper)
  - Kotlin Gradle plugin 2.5.0
  - JDK 21.0.7 (Oracle)
  - `com.android.tools.smali:smali-dexlib2:3.0.10` from Google Maven (exclusiveContent)
  - `com.android.tools:r8:9.6.3` from Google Maven (BSD-3-Clause, spike only)
  - Android SDK `platforms/android-36/android.jar` as `--lib`
- Spike: `spikes/e1-dexlib2/`, a standalone build. Run it with `./gradlew -p spikes/e1-dexlib2 run`. That one command makes all inputs and then parses them.
- Inputs. All but one were built locally from public jars. The one download (owner approved 16 Dec 2026) is `input/com.beemdevelopment.aegis_82.apk`, Aegis 3.4.3, versionCode 82, from https://f-droid.org/repo/com.beemdevelopment.aegis_82.apk. It is git-ignored and never committed.
  - `app-classes.jar`: `src/inputs/java/e1/App.java`. Crypto calls, lambdas, method refs, a string switch, try/catch.
  - Big jars: `kotlin-stdlib:2.5.0` + `kotlin-compiler-embeddable:2.5.0`. About 34,300 classes, so d8 splits them into 5 DEX files.
  - `spaced-classes.jar`: `src/inputsKt/kotlin/e1/Spaced.kt`. Has a method named `hash with space`.
- How each input was made:

  | Output dir | Tool and flags | Header |
  |---|---|---|
  | `d8-api26-v038` | d8 `--release --min-api 26` | 038 |
  | `d8-api28-v039` | d8 `--min-api 28` | 039 |
  | `d8-api36-v040` | d8 `--min-api 36` | **039** (d8 9.6.3 never writes 040; tried API 36 and 37, and the build-tools 36.0.0 d8 8.10.9 too) |
  | `d8-api30-spaced` | d8 `--min-api 30` on the spaced-name class | **039**, with a space in a method name |
  | `synthetic-v040` | the `d8-api30-spaced` file with magic bytes 4–6 set to `040` and Adler-32 recomputed (SHA-1 signature not updated) | 040 |
  | `d8-api36-v041-container` | d8 `--min-api 36` with JVM property `-Dcom.android.tools.r8.dexContainerExperiment=true` | 041, one 48.2 MB file, 5 sections |
  | `r8-full-api26` | R8 (full mode is the CLI default; `--pg-compat` not given), app only, `r8-rules.pro` | 038 |
  | `r8-full-big-api26` | R8 full mode on app + both big jars, `r8-rules-big.pro` (keep 2 mains, `-repackageclasses ''`, `-allowaccessmodification`, `-overloadaggressively`) | 038 |
  | `zip/*.apk` | the R8 big DEX and the 041 file each zipped as `classes.dex`, to test `ZipDexContainer` | — |

- For each DEX the spike opens every logical section (for 041: next header at `offset + file_size`). It then walks every class, method and instruction (decoding each opcode) and the try blocks, and counts string ids. Exceptions are counted per method, and the first 3 messages are kept. Time is wall-clock.
- 041 sections after 0 are opened with a subclass that calls the protected constructor `DexBackedDexFile(Opcodes, byte[], 0, true, headerOffset)`. The public `DexBackedDexFile(Opcodes, byte[], int offset)` treats `offset` as the **start of the file**. It then fails on section 1 with `DexUtil$InvalidFile: Invalid container_size 48236112 (exceeds buffer length 41237104)`.

SHA-256 of the inputs (DEX files are byte-identical between runs; zips are not, because of zip timestamps):
```
0eecec45de0da3ff1358004b51e2960d9178551643a6ed44f6496ea9ec999c19  input/com.beemdevelopment.aegis_82.apk
8ab66c3e1140cb53ef7ec9a711c2f9c1e07e95513de574d6afd5f78a446a2667  d8-api26-v038/classes.dex
b3164e68435526a57689f90d062ff7f385a00a93c83cfeff657a4bc3b54998f4  d8-api26-v038/classes2.dex
9704c8dc1390daa45f431aaec843c29acd123e8f8ded7be0c046e80364d2b5e0  d8-api26-v038/classes3.dex
33ce9f7d40bbe01c1ae0c81555804ed502fb7558d4ab9e043ee127dd44c2b8a8  d8-api26-v038/classes4.dex
42756b43a2bf0b5874642f72ab29903d4214e325b72f45fc699ce634674866f3  d8-api26-v038/classes5.dex
d279ea143c3aba79687e07d9a169f9cf0a3a8d39ef94ca391ed78283b24ec9ad  d8-api28-v039/classes.dex
08d002144e1833dfb3004e2117d6cc8ca6f12599a6ae64c5356c905cd02fb38c  d8-api28-v039/classes2.dex
18aba2478cf79dadbd038f3c074673fda23b4abb23c2e11c03482b935b022c67  d8-api28-v039/classes3.dex
fd563b2cc3f2730dfa71fe6eaa07011be5f9518d813768db79fecebd21eb371f  d8-api28-v039/classes4.dex
69856e2a35e11e35ed7bf76ac624515cc4bd849d97e06cd625875c74823050dc  d8-api28-v039/classes5.dex
49948edc583eaf28cce14f67b7866383e06b024e1517cb849e6abe0dc7ddf964  d8-api30-spaced/classes.dex
66cd45e4752f5756504220c181f27ade48c798ead808a64e81fe2aff2ac3d988  d8-api36-v040/classes.dex
4b3eb969bc173134a97d07c78372e10db350e79d064072558953d15506011e30  d8-api36-v040/classes2.dex
eb9fafa86835c852bd3f0b0c437622d69dcacb6121605e6fe6a800cb27b38d70  d8-api36-v040/classes3.dex
20575eecf045d8fe52b6c8d2882f998e5adf1bed9a5d603641d1c003564f19ec  d8-api36-v040/classes4.dex
526d7b0b8484c21315981d4d7c91108ef11b3a187c4e3bbb0ee08520a00f1654  d8-api36-v040/classes5.dex
be7a631282dc2a22fd3cdf4bf4d245e01d11685e07fe1e5c92bc19dd2ef65447  d8-api36-v041-container/classes.dex
19bb3164272f80ae40a61e0e844372fc0554b4768a42489f89a431a75adc3bd1  r8-full-api26/classes.dex
ea6619048eb337fd911be4790bc55b46d307da01a9d2c9ddce5516c6e156d585  r8-full-big-api26/classes.dex
25974879da47a7a581162dda8df8e3864808ccdf927395571b73c5ebbf3502ce  synthetic-v040/classes.dex
```

## Evidence (output excerpts; primary-source links with file path + line + commit/tag)

Per-file table from `./gradlew -p spikes/e1-dexlib2 run` (16 Dec 2026). "method errors" = methods whose walk threw:

| input | section | ver | classes | methods | instructions | string ids | method errors | ms |
|---|---|---|---|---|---|---|---|---|
| d8-api26-v038/classes.dex | 0 | 38 | 7043 | 54446 | 774407 | 64619 | 0 | 136 |
| d8-api26-v038/classes2..5.dex | 0 | 38 | 8169 / 6932 / 6486 / 5674 | 52395 / 53459 / 57221 / 41371 | 684351 / 757945 / 598713 / 555695 | — | 0 | 30–107 |
| d8-api28-v039/classes.dex | 0 | 39 | 7043 | 54446 | 774407 | 64619 | 0 | 43 |
| d8-api28-v039/classes2..5.dex | 0 | 39 | 8169 / 6932 / 6486 / 5674 | 52395 / 53459 / 57221 / 41371 | 684344 / 757945 / 598708 / 555695 | — | 0 | 20–27 |
| d8-api30-spaced/classes.dex | 0 | 39 | 1 | 4 | 29 | 44 | 0 | 0 |
| d8-api36-v040/classes..5.dex (header 039) | 0 | 39 | 7042 / 8167 / 6932 / 6486 / 5674 | 54444 / 52385 / 53459 / 57221 / 41371 | 774382 / 684242 / 757938 / 598707 / 555692 | — | 0 | 21–27 |
| synthetic-v040/classes.dex | 0 | **40** | 1 | 4 | 29 | 44 | 0 | 0 |
| d8-api36-v041-container/classes.dex | 0 @0 (first) | **41** | 6989 | 54288 | 771667 | 223033 | 0 | 30 |
| 〃 | 1 @6999008 | 41 | 8120 | 51891 | 682304 | 223033 | 0 | 29 |
| 〃 | 2 @13281180 | 41 | 7104 | 54421 | 766081 | 223033 | 0 | 28 |
| 〃 | 3 @20428556 | 41 | 6403 | 56133 | 587758 | 223033 | 0 | 24 |
| 〃 | 4 @26277016 (last) | 41 | 5685 | 42147 | 563200 | 223033 | 0 | 21 |
| r8-full-api26/classes.dex | 0 | 38 | 2 | 3 | 126 | 70 | 0 | 0 |
| r8-full-big-api26/classes.dex | 0 | 38 | 7142 | 43818 | 1183550 | 31996 | 0 | 28 |
| zip/r8-full-big.apk (`ZipDexContainer`) | classes.dex | 38 | 7142 | 43818 | 1183550 | 31996 | 0 | 38 |
| input/com.beemdevelopment.aegis_82.apk | classes.dex | 35 | 3839 | 24120 | 517990 | 31675 | 0 | 18 |
| 〃 | classes2.dex | 35 | 566 | 4622 | 53448 | 2139 | 0 | 3 |
| zip/v041-container.apk (`ZipDexContainer`) | entries `classes.dex/0` … `/4` | 41 | same as the 5 sections above | | | | 0 | 32–67 |

Checks on the table:
- **Aegis is R8 full mode.** The marker string in `classes.dex` reads: `~~R8{"backend":"dex","compilation-mode":"release",…,"min-api":23,"pg-map-id":"2673dd5","r8-mode":"full","version":"8.10.21"}`. `META-INF/com/android/build/gradle/app-metadata.properties` reads `androidGradlePluginVersion=8.10.0`. In the source at tag v3.4.3, `app/build.gradle` lines 90–92 have `minifyEnabled true` and `proguard-android-optimize.txt`, and `gradle.properties` does not turn full mode off.
- **041 against 039:** classes add up to 34,301 in both the 041 sections and the API-36 039 files, and methods to 258,880 in both. Instructions: 3,371,010 against 3,370,961 (+49, +0.0015%). I did not chase the small instruction difference; the likely cause is code d8 picks differently when the string pool is shared (not verified).
- **String pool in 041:** every section reports the same `string_ids_size`, 223,033. The 5 sections share one string pool, which is larger than the 64K of a single 039 file.
- **Plain factory call on 041:** `DexFileFactory.loadDexFile(<041 file>, null)` returns 6,989 classes, which is section 0 only. There is no error and no warning.
- **dexlib2 version map:** `VersionMap.mapDexVersionToApi`: 35→23, 37→25, 38→27, 39→29, 40→34, 41→35. 36 and 42 → -1 (unsupported).
- **d8 and spaced names:** d8 9.6.3 refuses a space in a SimpleName below API 30. The error is `Space characters in SimpleName 'hash with space' are not allowed prior to DEX version 040`. At `--min-api 30` it accepts the name **but still writes header 039**. dexlib2 parsed that file without error.

Primary sources:
- DEX format, `DEX_FILE_MAGIC` and "Container format" (https://source.android.com/docs/core/runtime/dex-format, read 16 Dec 2026):
  - "Support for version 040 of the format was added in the Android 10.0 release, which extended the set of allowed characters in SimpleNames."
  - "Support for version 041 of the format is experimental in the Android 16 release for testing the container format."
  - 041 "shouldn't be used for production code".
  - 041 header: `header_size` 0x78; `file_size` = "distance … to the next header or to the end of the whole file"; new fields `container_size` and `header_offset`; "All offsets are relative to the physical file".
- ART accepted versions: https://android.googlesource.com/platform/art/+/refs/heads/main/libdexfile/dex/standard_dex_file.cc, `kDexMagicVersions` = 035, 037, 038, 039, 040 ("Android Q … aka Android 10"), 041 ("Android V and beyond (aka Android 15)"). This is `main`, read 16 Dec 2026; no commit hash recorded.
  - The ART comment (Android 15) and the doc page (Android 16, experimental) disagree on the release for 041.
- dexlib2 3.0.10 API, read with `javap` from the Google Maven jar:
  - `DexBackedDexFile` has a protected `(Opcodes, byte[], int, boolean, int headerOffset)` constructor, plus `isDexContainerFirstEntry()`, `isDexContainerLastEntry()` and `getFileSize()`.
  - `HeaderItem` has `CONTAINER_SIZE_OFFSET` and `HEADER_OFFSET_OFFSET`.

## Impact on DESIGN (section and data file, proposed new text; or "none")

1. **§5.1.2 "DEX set"**: add this paragraph:
   > **DEX 041 container.** A `classesN.dex` entry with version 041 can hold several logical DEX sections. `DexIndex` walks them itself: section k+1 starts at `header_offset(k) + file_size(k)` and must lie before `container_size`. Each section is opened with `DexBackedDexFile(opcodes, buf, 0, true, headerOffset)` through a small subclass (the protected constructor). The plain `DexFileFactory.loadDexFile` and the public `(byte[], offset)` constructor read section 0 only. `Location.file` for section k > 0 is `classesN.dex#k`. A section whose `header_offset` or `file_size` is out of range is a unit failure with the code `DEX-CONTAINER-BAD-SECTION`, not a crash.
2. **Appendix A.5 budgets, the "Strings scanned, per string pool" row**: add "(a 041 container shares one string pool across its sections: scan it once per physical file, not once per section)". With the 223,033 shared strings from the test above, counting per section would scan about 1.1 million strings and hit the 1,000,000 limit on a normal file.
3. **Appendix B, dexlib2 row**: replace "DEX 041 container: M0 E1." with "DEX 038–041 parse with 0 errors (M0-01). 041: the caller must walk the sections (see §5.1.2); the plain factory reads section 0 only. 040: only a synthetic header test; d8/R8 9.6.3 writes 039 even with spaced names."
4. **§10 / Appendix A.18 test fixtures**: add two hostile-or-edge fixtures, built at test time with d8 (spike recipe):
   - a 041 container with ≥ 2 sections (assert every section's classes are seen);
   - a 039 file with a space in a method name (assert no parse error).
   A third case, a 041 container whose second `header_offset` points past `container_size`, belongs to the fuzz/hostile set.
5. **Appendix G, E1 row**: change "Open" to "Answered 16 Dec 2026 (M0-01): yes; 041 needs the section walk (§5.1.2)".
7. **Optional, §5.1.2**: the R8 marker `~~R8{…"r8-mode":"full"…}` is a cheap, exact signal of the build mode. It could feed the coverage notes. This is not v0.1 scope unless you want it.
6. **Appendix H, the dexlib2 maintenance risk**: no change needed. The "unknown DEX versions best-effort with a coverage signal" rule covers 042+; `VersionMap` returns -1 for those.

## Open points for the owner

1. Closed 16 Dec 2026: the owner approved the Aegis download; it parsed with 0 errors.
2. Closed 16 Dec 2026: the owner accepts the synthetic 040 test. d8/R8 9.6.3 never writes 040, and the only format change in 040 is the allowed SimpleName characters.
3. **The protected constructor is not a public API.** Relying on it ties the DEX pass to dexlib2 internals. An upgrade could break it, but the A.18 fixture in Impact 4 would catch that. The alternative is to slice the byte array per section ourselves, but that breaks the "offsets are relative to the physical file" rule, so I advise against it.
